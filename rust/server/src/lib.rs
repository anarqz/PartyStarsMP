// SPDX-License-Identifier: AGPL-3.0-or-later
// Built on NobodyPlaysLonelyNow by anarqz, https://github.com/InfinityMP/NobodyPlaysLonelyNow
// Its protocol and behaviour come from SuperstarsRecomp's tools/lobby_server.py; its Infinity sign-in, flooding rule,
// Beholder listing and portal pages from OpenSmashMP's server (whose authors are credited in README.md).
//! The PartyStarsMP server: SuperstarsRecomp's lobby and relay (MPLB v1) on a UDP port, signed-in players only, with
//! their records in SQLite; on a listener of this machine, the sign-in, `/status.json` and the Infinity portal's pages.

pub mod beholder;
pub mod flood;
pub mod lobby;
pub mod net;
pub mod portal;
pub mod records;
pub mod signin;
pub mod ticket;
pub mod wire;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::info;

use crate::lobby::{Lobby, Options};

/// Unix seconds now.
pub fn unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A lock, even one a panic left behind.
pub fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A new file only its owner reads (mode 0600 on unix).
pub fn write_private(file: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = file.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    open.open(file)?.write_all(data)
}

/// The ticket secret in `file`, without the end of its line; made (32 random bytes, as hex) if there is none.
pub fn ticket_secret(file: &Path) -> Result<Vec<u8>, String> {
    let shown = file.display();
    if !file.exists() {
        let bytes: [u8; 32] = rand::random();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        write_private(file, hex.as_bytes()).map_err(|e| format!("cannot write the ticket secret {shown}: {e}"))?;
        info!(file = %shown, "a new ticket secret");
    }
    let mut secret = std::fs::read(file).map_err(|e| format!("cannot read the ticket secret {shown}: {e}"))?;
    while matches!(secret.last(), Some(b'\r' | b'\n')) {
        secret.pop();
    }
    if secret.len() < ticket::SECRET_MIN {
        return Err(format!("the ticket secret {shown} is shorter than {} bytes", ticket::SECRET_MIN));
    }
    Ok(secret)
}

/// Everything the server is started with (`main.rs` reads it from the command line).
#[derive(Clone, Debug)]
pub struct Config {
    pub udp_bind: SocketAddr,
    pub signin_bind: SocketAddr,
    pub db: PathBuf,
    pub ticket_secret_file: PathBuf,
    pub ticket_minutes: u64,
    /// The lobby's options; its secret is read from `ticket_secret_file`.
    pub lobby: Options,
    pub identity: String,
    pub also: Vec<String>,
    pub audience: Option<String>,
    pub portal_token: Option<Vec<u8>>,
    pub beholder: Option<String>,
    pub endpoint: Option<String>,
    pub name: String,
    pub region: String,
    pub capacity: u32,
    pub beholder_key: Option<PathBuf>,
}

impl Config {
    /// The defaults, for a database at `db`.
    pub fn new(db: impl Into<PathBuf>) -> Config {
        let db = db.into();
        Config {
            udp_bind: "0.0.0.0:8945".parse().expect("an address"),
            signin_bind: "127.0.0.1:7320".parse().expect("an address"),
            ticket_secret_file: beside(&db, "lobby.secret"),
            db,
            ticket_minutes: 10,
            lobby: Options::new(Vec::new()),
            identity: "https://id.infinitymp.dev".into(),
            also: vec!["https://id.anarqz.dev".into()],
            audience: None,
            portal_token: None,
            beholder: None,
            endpoint: None,
            name: "PartyStarsMP".into(),
            region: "sa-east".into(),
            capacity: 1000,
            beholder_key: None,
        }
    }
}

/// A file beside the database.
pub fn beside(db: &Path, name: &str) -> PathBuf {
    db.parent().unwrap_or(Path::new("")).join(name)
}

/// The server, running.
pub struct Running {
    pub udp: SocketAddr,
    pub http: SocketAddr,
    stop: oneshot::Sender<()>,
    done: JoinHandle<()>,
}

impl Running {
    /// Stops: every open room and match is closed in the records, which are all written before this returns.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.done.await;
    }
}

/// Starts the server.
pub async fn start(c: Config) -> Result<Running, String> {
    let mut options = c.lobby.clone();
    options.secret = ticket_secret(&c.ticket_secret_file)?;
    if options.require_ticket && c.audience.is_none() {
        return Err("--audience is required: players sign in with tokens addressed to this server (or --open)".into());
    }
    let db = records::open(&c.db).map_err(|e| format!("cannot open {}: {e}", c.db.display()))?;
    let start = records::start(&db, unix()).map_err(|e| format!("cannot read {}: {e}", c.db.display()))?;
    let writer = records::Writer::spawn(db);
    let secret = options.secret.clone();
    let flood = options.flood;
    let lobby = Arc::new(Mutex::new(Lobby::new(options, start, Instant::now())));

    let udp = UdpSocket::bind(c.udp_bind).await.map_err(|e| format!("cannot listen on UDP {}: {e}", c.udp_bind))?;
    let udp_at = udp.local_addr().map_err(|e| e.to_string())?;
    let tcp = signin::listen(c.signin_bind).await.map_err(|e| format!("cannot listen on {}: {e}", c.signin_bind))?;
    let http_at = tcp.local_addr().map_err(|e| e.to_string())?;
    info!(at = %udp_at, db = %c.db.display(), "lobby open (UDP, MPLB v1)");
    info!(mode = ?flood, "flooding: every caller's calls counted, 300 at once and 10 a second");

    let mut tasks = Vec::new();
    let mut router = portal::status_router(lobby.clone(), udp_at.port());
    if let Some(audience) = c.audience.clone() {
        let identity = Arc::new(signin::Identity::new(signin::Settings {
            identity: c.identity.clone(),
            also: c.also.clone(),
            audience: audience.clone(),
            ticket_secs: c.ticket_minutes * 60,
        }));
        match identity.refresh().await {
            Ok(keys) => info!(identity = c.identity, keys, "the Identity Provider's keys"),
            Err(e) => tracing::warn!("the Identity Provider's keys: {e} (asked again when a player signs in)"),
        }
        router = router.merge(signin::router(identity.clone(), secret, lobby.clone()));
        tasks.push(tokio::spawn(signin::recheck(identity, lobby.clone())));
        info!(at = %http_at, audience, "sign-in open (HTTP, this machine only): POST /signin/v1/ticket");
    }
    if let Some(token) = c.portal_token.clone() {
        router = router.merge(portal::router(token, lobby.clone(), c.db.clone()));
        info!(at = %http_at, "the Infinity portal's pages (its token only): GET /seat/v1/lobbies, /seat/v1/players/GAMERTAG");
    }
    let none = || async {
        (StatusCode::NOT_FOUND, [(header::CONTENT_TYPE, "application/json")], r#"{"error":"not found"}"#).into_response()
    };
    router = router.fallback(none);
    info!(at = %http_at, "GET /status.json");
    tasks.push(tokio::spawn(net::serve(tcp, router)));

    if let (Some(url), Some(endpoint)) = (c.beholder.clone(), c.endpoint.clone()) {
        let key = c.beholder_key.clone().unwrap_or_else(|| beside(&c.db, "beholder.key"));
        let settings = beholder::Settings {
            url,
            name: c.name.clone(),
            region: c.region.clone(),
            endpoint,
            identity: c.identity.clone(),
            capacity: c.capacity,
            port: udp_at.port(),
        };
        let listing = beholder::Listing::open(&key, settings)?;
        info!(id = listing.id(), "listed at the Beholder every 30 s, as {}", beholder::GAME);
        tasks.push(tokio::spawn(listing.keep(lobby.clone())));
    }

    let records = writer.sender();
    let udp_task = tokio::spawn(net::datagrams(udp, lobby.clone(), records.clone()));
    let (stop, stopped) = oneshot::channel::<()>();
    let done = tokio::spawn(async move {
        let _ = stopped.await;
        udp_task.abort();
        let _ = udp_task.await;
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }
        {
            let mut l = locked(&lobby);
            l.close_all(unix());
            for r in l.take_records() {
                let _ = records.send(r);
            }
        }
        drop(records);
        let _ = tokio::task::spawn_blocking(move || writer.finish()).await;
        info!("stopped: open rooms and matches closed in the records");
    });
    Ok(Running { udp: udp_at, http: http_at, stop, done })
}
