// SPDX-License-Identifier: AGPL-3.0-or-later
// Copied from OpenSmashMP's rust/server/src/signin.rs (GPL-3.0-or-later), by its authors, with sign-in by address
// added for the game as it is released.
//! Signing in with an Infinity account: the player's identity token in, a lobby ticket out.
//!
//! `POST /signin/v1/ticket`, with `Authorization: Bearer <identity token>` and no body, answers
//! `{"ticket", "expires", "name"}`: a lobby ticket (`ticket.rs`) for the token's account, under its gamertag, for
//! [`Settings::ticket_secs`]. The token must be addressed to this server (its `aud` exactly `--audience`) and signed by
//! the Identity Provider, whose public keys come from its `GET /identity/v1/keys`: at start, and again when a token
//! names a key not known yet. The Identity Provider gives no token to a banned account or one it does not let play.
//!
//! The sign-in also *authorizes* the caller's public IP for that account until the ticket expires (`lobby.rs`): the
//! game as released speaks v1 and sends no ticket, so its CREATE_ROOM or JOIN_ROOM from that IP is taken as the
//! account's.
//!
//! This is served on a listener of its own, on this machine only: an HTTPS front sends it there, so identity tokens
//! never cross the internet in the clear and the lobby's public port never takes one.
//!
//! Every 30 seconds ([`recheck`]) the server sends the Identity Provider the last token of each player signed in here
//! (`POST /identity/v1/seats/check`), and bars those it says may not play any more (banned, account deleted): they are
//! put out of their room, their authorization ends, and the tickets they still hold are refused. A new sign-in, which
//! the Identity Provider allows only once they may play, lifts it.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Router};
use identity_token::{Claims, TokenError, Verifier};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::flood::Bucket;
use crate::lobby::{Caller, Lobby};
use crate::net::From;
use crate::{locked, ticket, unix};

const KEYS: &str = "/identity/v1/keys";
/// Keys are fetched again at most this often for a token with an unknown key.
const REFRESH: Duration = Duration::from_secs(30);
const TIMEOUT: Duration = Duration::from_secs(10);
/// Tickets a second from one address, and how many at once.
const PER_ADDRESS: (f64, f64) = (1.0, 20.0);
/// For one account: one every 10 seconds, 6 at once (the starter asks again every few minutes).
const PER_ACCOUNT: (f64, f64) = (0.1, 6.0);
const MAX_KEPT: usize = 4096;
/// Signed-in accounts remembered at most.
const MAX_SEATED: usize = 100_000;
/// How often the Identity Provider is asked about the players here; one without the seat check, again.
const RECHECK: Duration = Duration::from_secs(30);
const RECHECK_UNSUPPORTED: Duration = Duration::from_secs(600);
/// Tokens a call at most (the Identity Provider reads 32, in a 16 KiB body).
const BATCH_TOKENS: usize = 32;
const BATCH_BYTES: usize = 12 * 1024;

pub struct Settings {
    /// The Identity Provider: its public URL, the issuer its tokens name, where its keys are.
    pub identity: String,
    /// Its other public URLs, whose tokens are its own too (the one it had before it moved).
    pub also: Vec<String>,
    /// This server as tokens address it.
    pub audience: String,
    pub ticket_secs: u64,
}

pub struct Identity {
    settings: Settings,
    http: reqwest::Client,
    known: Mutex<Known>,
    /// Each signed-in account's last identity token, and until when its last ticket holds (unix seconds).
    seated: Mutex<HashMap<String, (String, u64)>>,
}

struct Known {
    verifier: Verifier,
    keys: usize,
    fetched: Option<Instant>,
}

impl Identity {
    pub fn new(settings: Settings) -> Self {
        let verifier = Verifier::new(&settings.identity).also_issuers(&settings.also);
        let http = reqwest::Client::builder().timeout(TIMEOUT).build().expect("an HTTP client");
        let known = Mutex::new(Known { verifier, keys: 0, fetched: None });
        Identity { settings, http, known, seated: Mutex::default() }
    }

    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn ticket_secs(&self) -> u64 {
        self.settings.ticket_secs
    }

    /// Fetch the Identity Provider's keys now: how many there are.
    pub async fn refresh(&self) -> Result<usize, String> {
        self.known().fetched = Some(Instant::now());
        let url = format!("{}{KEYS}", self.settings.identity.trim_end_matches('/'));
        let answer = self.http.get(&url).send().await.map_err(|e| format!("{url}: {e}"))?;
        if !answer.status().is_success() {
            return Err(format!("{url}: HTTP {}", answer.status().as_u16()));
        }
        let keys: Value = answer.json().await.map_err(|e| format!("{url}: {e}"))?;
        let verifier = self.verifier_of(&keys).map_err(|e| format!("{url}: {e}"))?;
        let n = keys["keys"].as_array().map_or(0, Vec::len);
        let mut known = self.known();
        (known.verifier, known.keys) = (verifier, n);
        Ok(n)
    }

    /// A verifier with the keys of `GET /identity/v1/keys`'s answer, which must be this Identity Provider's.
    pub fn verifier_of(&self, keys: &Value) -> Result<Verifier, String> {
        let mut verifier = Verifier::new(&self.settings.identity).also_issuers(&self.settings.also);
        let signs_as = keys["issuer"].as_str().unwrap_or_default();
        if !verifier.is_issuer(signs_as) {
            return Err(format!("it signs as {:?}, not {}", keys["issuer"], self.settings.identity));
        }
        for k in keys["keys"].as_array().into_iter().flatten() {
            let (Some(kid), Some(public)) = (k["kid"].as_str(), k["publicKey"].as_str()) else { continue };
            verifier.add(kid, public).map_err(|e| format!("key {kid}: {e:?}"))?;
        }
        Ok(verifier)
    }

    /// The claims of a token addressed to this server, exactly.
    async fn check(&self, token: &str) -> Result<Claims, TokenError> {
        let audience = &self.settings.audience;
        let verify = || {
            let claims = self.known().verifier.verify(token, Some(audience), unix())?;
            if claims.aud != *audience {
                return Err(TokenError::WrongAudience);
            }
            Ok(claims)
        };
        let first = verify();
        if first != Err(TokenError::UnknownKey) {
            return first;
        }
        if self.known().fetched.is_none_or(|at| at.elapsed() >= REFRESH) {
            if let Err(e) = self.refresh().await {
                warn!("the Identity Provider's keys: {e}");
            }
        }
        verify()
    }
}

struct Shared {
    identity: Arc<Identity>,
    secret: Vec<u8>,
    rates: Mutex<HashMap<String, Bucket>>,
    lobby: Option<Arc<Mutex<Lobby>>>,
}

impl Shared {
    fn allowed(&self, key: String, (rate, burst): (f64, f64), now: Instant) -> bool {
        let mut rates = self.rates.lock().unwrap_or_else(|p| p.into_inner());
        if rates.len() > MAX_KEPT {
            rates.retain(|_, b| b.idle_for(now).as_secs_f64() < 60.0);
        }
        rates.entry(key).or_insert_with(|| Bucket::new(rate, burst, now)).take(now, 1.0)
    }

    /// A sign-in counted against its caller for flooding (`flood.rs`): before the token is read, its address; then its
    /// account, which a timeout for flooding keeps from signing in.
    fn counted(&self, who: Caller<'_>, now: Instant) -> Result<(), Refused> {
        let Some(lobby) = &self.lobby else { return Ok(()) };
        locked(lobby)
            .call(who, "signin", now, unix())
            .map_err(|_| Refused(StatusCode::TOO_MANY_REQUESTS, "too many calls to the server: try again later"))
    }
}

/// An answer that is not a ticket.
struct Refused(StatusCode, &'static str);

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        (self.0, [(header::CONTENT_TYPE, "application/json")], json!({"error": self.1}).to_string()).into_response()
    }
}

pub fn router(identity: Arc<Identity>, secret: Vec<u8>, lobby: Arc<Mutex<Lobby>>) -> Router {
    let shared = Shared { identity, secret, rates: Mutex::default(), lobby: Some(lobby) };
    let method = || async { Refused(StatusCode::METHOD_NOT_ALLOWED, "method not allowed") };
    Router::new()
        .route("/signin/v1/ticket", post(signed_in).fallback(method))
        .layer(axum::extract::DefaultBodyLimit::max(1024))
        .layer(axum::middleware::from_fn(whose))
        .with_state(Arc::new(shared))
}

/// The caller's address: as the HTTPS front on this machine names it (it sets `CF-Connecting-IP` to the peer it took
/// the request from), or the connection's.
async fn whose(Extension(From(peer)): Extension<From>, mut request: Request, next: Next) -> Response {
    let ip = caller(peer, request.headers());
    request.extensions_mut().insert(From(ip));
    next.run(request).await
}

pub fn caller(peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let named = |name: &str| {
        let value = headers.get_all(name).iter().next_back()?.to_str().ok()?;
        value.rsplit(',').next()?.trim().parse::<IpAddr>().ok()
    };
    let front = peer.is_loopback().then(|| named("cf-connecting-ip").or_else(|| named("x-forwarded-for"))).flatten();
    front.unwrap_or(peer)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token.trim()).filter(|t| !t.is_empty())
}

/// The lobby ticket of a signed-in player, as the lobby reads it.
fn ticket_for(secret: &[u8], account: &str, name: &str, now: u64, secs: u64) -> Option<(String, u64)> {
    let expires = now + secs;
    let signed = ticket::sign(secret, &format!("{account}|{name}|{expires}|{now}"));
    let read = ticket::check(secret, Some(signed.as_bytes()), now).ok()?;
    (read.account == account && read.name == name).then_some((signed, expires))
}

async fn signed_in(State(shared): State<Arc<Shared>>, Extension(From(ip)): Extension<From>, headers: HeaderMap) -> Response {
    match ticket(&shared, ip, &headers).await {
        Ok(answer) => {
            ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], answer.to_string())
                .into_response()
        }
        Err(refused) => refused.into_response(),
    }
}

async fn ticket(shared: &Shared, ip: IpAddr, headers: &HeaderMap) -> Result<Value, Refused> {
    let now = Instant::now();
    if !shared.allowed(format!("ip {ip}"), PER_ADDRESS, now) {
        return Err(Refused(StatusCode::TOO_MANY_REQUESTS, "too many requests"));
    }
    shared.counted(Caller::Address(ip), now)?;
    let token = bearer(headers).ok_or(Refused(StatusCode::UNAUTHORIZED, "no identity token"))?;
    let claims = shared.identity.check(token).await.map_err(|e| match e {
        TokenError::UnknownKey if shared.identity.known().keys == 0 => {
            Refused(StatusCode::SERVICE_UNAVAILABLE, "sign-in is unavailable: try again later")
        }
        TokenError::Expired => Refused(StatusCode::UNAUTHORIZED, "the identity token has expired"),
        TokenError::WrongAudience => Refused(StatusCode::UNAUTHORIZED, "the identity token is for another server"),
        _ => Refused(StatusCode::UNAUTHORIZED, "the identity token is not valid"),
    })?;
    // What is kept for a player is kept under the account id; the gamertag can change hands.
    let account = claims.uid.as_deref().ok_or(Refused(StatusCode::UNAUTHORIZED, "sign in again: no account id"))?;
    if !shared.allowed(format!("account {account}"), PER_ACCOUNT, now) {
        return Err(Refused(StatusCode::TOO_MANY_REQUESTS, "too many requests"));
    }
    shared.counted(Caller::Player { account, name: &claims.name, from: ip }, now)?;
    let secs = shared.identity.settings.ticket_secs;
    let (signed, expires) = ticket_for(&shared.secret, account, &claims.name, unix(), secs)
        .ok_or(Refused(StatusCode::FORBIDDEN, "this account cannot play here"))?;
    let mut seated = shared.identity.seated.lock().unwrap_or_else(|p| p.into_inner());
    if seated.len() >= MAX_SEATED && !seated.contains_key(account) {
        let now = unix();
        seated.retain(|_, (_, until)| *until > now);
    }
    seated.insert(account.to_string(), (token.to_string(), expires));
    drop(seated);
    if let Some(lobby) = &shared.lobby {
        let mut lobby = locked(lobby);
        lobby.unbar(account); // (the Identity Provider gave a token: it may play)
        lobby.authorize(ip, account, &claims.name, expires, unix());
    }
    info!(name = claims.name, "signed in");
    Ok(json!({"ticket": signed, "expires": expires, "name": claims.name}))
}

/// What one check found.
#[derive(Debug, PartialEq, Eq)]
enum Checked {
    /// The accounts gone, and why.
    Gone(Vec<(String, String)>),
    Unsupported,
}

impl Identity {
    /// The tokens of the accounts in `accounts` that signed in here, in batches the Identity Provider reads; those of
    /// accounts no longer here whose tickets have ended are forgotten.
    fn batches(&self, accounts: &[String], now: u64) -> Vec<Vec<(String, String)>> {
        let mut seated = self.seated.lock().unwrap_or_else(|p| p.into_inner());
        seated.retain(|account, (_, until)| *until > now || accounts.contains(account));
        let mut out: Vec<Vec<(String, String)>> = vec![];
        let mut bytes = 0;
        for account in accounts {
            let Some((token, _)) = seated.get(account) else { continue };
            if out.last().is_none_or(|b| b.len() >= BATCH_TOKENS || bytes + token.len() > BATCH_BYTES) {
                out.push(vec![]);
                bytes = 0;
            }
            bytes += token.len() + 3;
            out.last_mut().expect("just made").push((account.clone(), token.clone()));
        }
        out
    }

    /// Asks the Identity Provider which of these accounts' players may not play any more.
    async fn seats_check(&self, batch: &[(String, String)]) -> Result<Checked, String> {
        let url = format!("{}/identity/v1/seats/check", self.settings.identity.trim_end_matches('/'));
        let tokens: Vec<&str> = batch.iter().map(|(_, t)| t.as_str()).collect();
        let body = json!({"aud": self.settings.audience, "tokens": tokens});
        let answer = self.http.post(&url).json(&body).send().await.map_err(|e| format!("{url}: {e}"))?;
        match answer.status().as_u16() {
            200 => {}
            404 | 405 => return Ok(Checked::Unsupported),
            code => return Err(format!("{url}: HTTP {code}")),
        }
        let v: Value = answer.json().await.map_err(|e| format!("{url}: {e}"))?;
        Ok(Checked::Gone(gone_of(&v, batch).ok_or_else(|| format!("{url}: no gone list"))?))
    }
}

/// The accounts an answer of `seats/check` names, by their place in `batch`, and why.
fn gone_of(answer: &Value, batch: &[(String, String)]) -> Option<Vec<(String, String)>> {
    let gone = answer["gone"].as_array()?;
    let named = |g: &Value| {
        let (account, _) = batch.get(usize::try_from(g["index"].as_u64()?).ok()?)?;
        Some((account.clone(), g["reason"].as_str().unwrap_or("GONE").to_string()))
    };
    Some(gone.iter().filter_map(named).collect())
}

/// Whether so many gone at once is to be believed: more than half of several is a fault there, not a wave of bans.
fn believable(gone: usize, asked: usize) -> bool {
    asked < 3 || gone * 2 <= asked
}

/// Bars what a seat check found gone: put out of the lobby until `until`. Whether each was in.
fn bar_gone(lobby: &Mutex<Lobby>, identity: &Identity, gone: Vec<(String, String)>, until: u64) {
    for (account, reason) in gone {
        let was_in = locked(lobby).bar(&account, until, unix());
        identity.seated.lock().unwrap_or_else(|p| p.into_inner()).remove(&account);
        info!(account, reason, was_in, "may not play any more: barred");
    }
}

/// Runs for good: every 30 seconds, the players here who may not play any more are barred.
pub async fn recheck(identity: Arc<Identity>, lobby: Arc<Mutex<Lobby>>) {
    let mut wait = RECHECK;
    loop {
        tokio::time::sleep(wait).await;
        wait = RECHECK;
        let accounts = locked(&lobby).accounts();
        let now = unix();
        for batch in identity.batches(&accounts, now) {
            match identity.seats_check(&batch).await {
                Ok(Checked::Gone(gone)) if !believable(gone.len(), batch.len()) => {
                    warn!(
                        gone = gone.len(),
                        asked = batch.len(),
                        "the Identity Provider says too many are gone at once: nobody barred"
                    );
                }
                Ok(Checked::Gone(gone)) => bar_gone(&lobby, &identity, gone, now + identity.settings.ticket_secs + 60),
                Ok(Checked::Unsupported) => {
                    warn!("the Identity Provider has no seat check: asked again in 10 minutes");
                    wait = RECHECK_UNSUPPORTED;
                    break;
                }
                Err(e) => {
                    warn!("the seat check: {e}");
                    break;
                }
            }
        }
    }
}

/// A listener for the sign-in, which must be on this machine.
pub async fn listen(at: SocketAddr) -> io::Result<TcpListener> {
    if !at.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "it takes identity tokens: on this machine only (127.0.0.1)",
        ));
    }
    TcpListener::bind(at).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lobby::{Options, Start};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine;
    use ed25519_dalek::SigningKey;
    use identity_token::Issuer;

    const SECRET: &[u8] = b"a test secret, of these tests only";
    const ME: &str = "https://partystarsmp.example.net";
    const ID: &str = "https://id.example.net";

    pub(crate) fn identity(also: &[&str]) -> (Identity, Issuer) {
        let issuer = Issuer::new(ID, "k1", SigningKey::from_bytes(&[7; 32]), 600);
        let settings = Settings {
            identity: ID.into(),
            also: also.iter().map(ToString::to_string).collect(),
            audience: ME.into(),
            ticket_secs: 600,
        };
        let id = Identity::new(settings);
        let keys = json!({"issuer": ID, "keys": [{"kid": "k1", "publicKey": issuer.public_key_b64()}]});
        let verifier = id.verifier_of(&keys).unwrap();
        (id.known().verifier, id.known().keys) = (verifier, 1);
        (id, issuer)
    }

    fn shared(id: Identity) -> Shared {
        Shared { identity: Arc::new(id), secret: SECRET.to_vec(), rates: Mutex::default(), lobby: None }
    }

    fn asking(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        h
    }

    const UID: &str = "0123456789abcdef0123456789abcdef";
    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 5));

    #[tokio::test]
    async fn a_token_becomes_a_ticket() {
        let (id, issuer) = identity(&[]);
        let s = shared(id);
        let token = issuer.sign("ann", UID, "Ann", ME, unix());
        let answer = ticket(&s, IP, &asking(&token)).await.ok().unwrap();
        let t = answer["ticket"].as_str().unwrap();
        assert!(t.len() <= ticket::MAX);
        let player = ticket::check(SECRET, Some(t.as_bytes()), unix()).unwrap();
        assert_eq!((player.account.as_str(), player.name.as_str()), (UID, "Ann"));
        assert_eq!(answer["name"], "Ann");
        assert!(answer["expires"].as_u64().unwrap() >= unix() + 590);
    }

    #[tokio::test]
    async fn a_sign_in_authorizes_its_address() {
        let (id, issuer) = identity(&[]);
        let lobby = Arc::new(Mutex::new(Lobby::new(Options::new(SECRET.to_vec()), Start::default(), Instant::now())));
        let s = Shared { lobby: Some(lobby.clone()), ..shared(id) };
        locked(&lobby).bar(UID, unix() + 600, unix());
        ticket(&s, IP, &asking(&issuer.sign("ann", UID, "Ann", ME, unix()))).await.ok().unwrap();
        assert_eq!(locked(&lobby).accounts(), [UID], "authorized, and no longer barred");
        let mut l = locked(&lobby);
        l.received(&crate::wire::create_room(1, 4, "", false), SocketAddr::new(IP, 1234), Instant::now(), unix());
        let joined = crate::wire::read_room_joined(&l.take_out()[0].1).unwrap();
        assert_eq!(joined.0, crate::wire::JOINED);
        assert_eq!(l.seen().lobbies[0].players, ["Ann"]);
    }

    #[tokio::test]
    async fn only_good_tokens_for_this_server() {
        let (id, issuer) = identity(&[]);
        let s = shared(id);
        let now = unix();
        let other = Issuer::new(ID, "k1", SigningKey::from_bytes(&[8; 32]), 600);
        let foreign = Issuer::new("https://id.elsewhere.net", "k1", SigningKey::from_bytes(&[7; 32]), 600);
        for (token, why) in [
            (issuer.sign("ann", UID, "Ann", "https://another.example.net", now), StatusCode::UNAUTHORIZED),
            (issuer.sign("ann", UID, "Ann", &format!("{ME}/"), now), StatusCode::UNAUTHORIZED),
            (issuer.sign("ann", UID, "Ann", ME, now - 3600), StatusCode::UNAUTHORIZED),
            (other.sign("ann", UID, "Ann", ME, now), StatusCode::UNAUTHORIZED),
            (foreign.sign("ann", UID, "Ann", ME, now), StatusCode::UNAUTHORIZED),
            ("nplnid1.x.y".into(), StatusCode::UNAUTHORIZED),
            (issuer.sign("ann", "not|an|id", "Ann", ME, now), StatusCode::FORBIDDEN),
            (issuer.sign("ann", UID, "Ann|x", ME, now), StatusCode::FORBIDDEN),
        ] {
            assert_eq!(ticket(&s, IP, &asking(&token)).await.err().unwrap().0, why, "{token}");
        }
        assert_eq!(ticket(&s, IP, &HeaderMap::new()).await.err().unwrap().0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_former_issuer_too() {
        let (id, _) = identity(&["https://id.old.example.net"]);
        let s = shared(id);
        let old = Issuer::new("https://id.old.example.net", "k1", SigningKey::from_bytes(&[7; 32]), 600);
        assert!(ticket(&s, IP, &asking(&old.sign("ann", UID, "Ann", ME, unix()))).await.is_ok());
    }

    #[tokio::test]
    async fn no_token_without_an_account_id() {
        let (id, issuer) = identity(&[]);
        let s = shared(id);
        let signed = issuer.sign("ann", UID, "Ann", ME, unix());
        let payload = signed.split('.').nth(1).unwrap();
        let mut claims: Value = serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
        claims.as_object_mut().unwrap().remove("uid");
        let body = format!("nplnid1.{}", B64.encode(claims.to_string()));
        let sig = ed25519_dalek::Signer::sign(&SigningKey::from_bytes(&[7; 32]), body.as_bytes());
        let token = format!("{body}.{}", B64.encode(sig.to_bytes()));
        assert_eq!(ticket(&s, IP, &asking(&token)).await.err().unwrap().1, "sign in again: no account id");
    }

    #[tokio::test]
    async fn not_too_often() {
        let (id, issuer) = identity(&[]);
        let s = shared(id);
        let token = issuer.sign("ann", UID, "Ann", ME, unix());
        let mut ok = 0;
        for _ in 0..7 {
            ok += usize::from(ticket(&s, IP, &asking(&token)).await.is_ok());
        }
        assert_eq!(ok, 6, "an account: 6 at once");
    }

    #[tokio::test]
    async fn the_seat_check_bars_who_is_gone() {
        let (id, issuer) = identity(&[]);
        let lobby = Arc::new(Mutex::new(Lobby::new(Options::new(SECRET.to_vec()), Start::default(), Instant::now())));
        let s = Shared { lobby: Some(lobby.clone()), ..shared(id) };
        let other = "fedcba9876543210fedcba9876543210";
        for (uid, name) in [(UID, "Ann"), (other, "Bob")] {
            ticket(&s, IP, &asking(&issuer.sign(&name.to_lowercase(), uid, name, ME, unix()))).await.ok().unwrap();
        }
        let id = &s.identity;
        let batches = id.batches(&locked(&lobby).accounts(), unix());
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 2);
        // the Identity Provider's answer: Bob is gone
        let answer =
            json!({"gone": [{"index": batches[0].iter().position(|(a, _)| a == other).unwrap(), "reason": "BANNED"}]});
        let gone = gone_of(&answer, &batches[0]).unwrap();
        assert!(believable(gone.len(), batches[0].len()));
        bar_gone(&lobby, id, gone, unix() + 700);
        assert_eq!(locked(&lobby).accounts(), [UID], "Bob is out");
        let mut l = locked(&lobby);
        l.received(&crate::wire::auth(1, b"x", "1"), SocketAddr::new(IP, 9), Instant::now(), unix());
        drop(l);
        let t = ticket::sign(SECRET, &format!("{other}|Bob|{}", unix() + 100));
        let mut l = locked(&lobby);
        l.take_out();
        l.received(&crate::wire::auth(1, t.as_bytes(), "1"), SocketAddr::new(IP, 9), Instant::now(), unix());
        assert_eq!(crate::wire::read_auth_resp(&l.take_out()[0].1).unwrap().0, crate::wire::AUTH_BARRED);
    }

    #[test]
    fn many_in_batches() {
        let (id, _) = identity(&[]);
        let accounts: Vec<String> = (0..70).map(|i| format!("{i:032x}")).collect();
        for a in &accounts {
            id.seated.lock().unwrap().insert(a.clone(), ("t".repeat(300), unix() + 600));
        }
        let sizes: Vec<usize> = id.batches(&accounts, unix()).iter().map(Vec::len).collect();
        assert_eq!(sizes, [32, 32, 6]);
        id.batches(&[], unix() + 3600);
        assert!(id.seated.lock().unwrap().is_empty(), "forgotten once out and their tickets ended");
    }

    #[test]
    fn what_seats_check_says() {
        let batch = vec![("a".to_string(), "ta".to_string()), ("b".to_string(), "tb".to_string())];
        let answer = json!({"gone": [{"index": 1, "name": "Bob", "reason": "BANNED"}, {"index": 7}], "unread": []});
        assert_eq!(gone_of(&answer, &batch), Some(vec![("b".to_string(), "BANNED".to_string())]));
        assert_eq!(gone_of(&json!({}), &batch), None);
        assert!(believable(1, 2) && believable(2, 4) && !believable(3, 4) && believable(2, 2));
    }

    #[test]
    fn keys_of_another_identity_provider_are_refused() {
        let (id, issuer) = identity(&[]);
        let keys =
            json!({"issuer": "https://id.elsewhere.net", "keys": [{"kid": "k1", "publicKey": issuer.public_key_b64()}]});
        assert!(id.verifier_of(&keys).is_err());
    }

    #[test]
    fn the_bearer_and_the_caller() {
        let mut h = HeaderMap::new();
        for (value, token) in
            [("Bearer abc", Some("abc")), ("bearer  abc ", Some("abc")), ("Basic abc", None), ("Bearer ", None)]
        {
            h.insert(header::AUTHORIZATION, value.parse().unwrap());
            assert_eq!(bearer(&h), token, "{value}");
        }
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        h.insert("cf-connecting-ip", "198.51.100.4".parse().unwrap());
        assert_eq!(caller(loopback, &h), "198.51.100.4".parse::<IpAddr>().unwrap(), "from the HTTPS front");
        assert_eq!(caller(IP, &h), IP, "anybody else names nobody");
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.1, 198.51.100.5".parse().unwrap());
        assert_eq!(caller(loopback, &h), "198.51.100.5".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn only_on_this_machine() {
        assert!(listen("0.0.0.0:0".parse().unwrap()).await.is_err());
        assert!(listen("127.0.0.1:0".parse().unwrap()).await.is_ok());
    }
}
