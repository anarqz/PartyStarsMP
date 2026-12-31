// SPDX-License-Identifier: AGPL-3.0-or-later
// After OpenSmashMP's rust/server/src/portal.rs (GPL-3.0-or-later), by its authors: the same rules.
//! What the Infinity portal reads, on the sign-in listener (this machine only, behind the HTTPS front):
//!
//! - `GET /seat/v1/lobbies`: the rooms, and who is in none, by gamertag;
//! - `GET /seat/v1/players/{gamertag}`: a player's card.
//!
//! Only the portal gets an answer: the request carries the seats' stats token (`Authorization: Bearer`), and no
//! `CF-Connecting-IP`, which the HTTPS front sets on every request but the portal's. No room code, account id or
//! address is ever in an answer.
//!
//! And for anybody, `GET /status.json`: counts only, no names.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use tracing::error;

use crate::lobby::{Lobby, Seen};
use crate::{locked, records, unix};

/// What the portal shows at most: lobbies, and players in one.
const MAX_LOBBIES: usize = 60;
const MAX_PLAYERS: usize = 32;
/// Players in no lobby listed at most.
const MAX_IDLE: usize = 500;
/// The longest gamertag asked for.
const MAX_NAME: usize = 64;

struct Shared {
    token: Vec<u8>,
    lobby: Arc<Mutex<Lobby>>,
    db: PathBuf,
}

type Server = State<Arc<Shared>>;

fn answer(status: StatusCode, v: &Value) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], v.to_string())
        .into_response()
}

fn refused(status: StatusCode, why: &str) -> Response {
    answer(status, &json!({"error": why}))
}

/// The stats token from a file, without the end of its line.
pub fn token(file: &str) -> Result<Vec<u8>, String> {
    let mut token = std::fs::read(file).map_err(|e| format!("cannot read the portal's token {file}: {e}"))?;
    while matches!(token.last(), Some(b'\r' | b'\n' | b' ')) {
        token.pop();
    }
    if token.len() < 16 {
        return Err(format!("the portal's token {file} is shorter than 16 bytes"));
    }
    Ok(token)
}

pub fn router(token: Vec<u8>, lobby: Arc<Mutex<Lobby>>, db: PathBuf) -> Router {
    let shared = Arc::new(Shared { token, lobby, db });
    Router::new()
        .route("/seat/v1/lobbies", get(lobbies))
        .route("/seat/v1/players/:name", get(player))
        .layer(axum::middleware::from_fn_with_state(shared.clone(), only_the_portal))
        .with_state(shared)
}

/// Equal, in a time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// The portal, and nobody else: the token, and no address the HTTPS front names (it names every other caller's).
fn from_the_portal(token: &[u8], headers: &HeaderMap) -> bool {
    if headers.contains_key("cf-connecting-ip") {
        return false;
    }
    let Some(value) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else { return false };
    let Some((scheme, given)) = value.split_once(' ') else { return false };
    scheme.eq_ignore_ascii_case("bearer") && same(given.trim().as_bytes(), token)
}

async fn only_the_portal(State(shared): Server, request: Request, next: Next) -> Response {
    if !from_the_portal(&shared.token, request.headers()) {
        return refused(StatusCode::NOT_FOUND, "not found");
    }
    next.run(request).await
}

fn unix_ms() -> u64 {
    unix() * 1000
}

/// The lobbies as the portal reads them: kind "room"; state "waiting" or "playing".
pub fn lobbies_json(seen: Seen, at: u64) -> Value {
    let mut all = seen.lobbies;
    all.retain(|s| !s.players.is_empty());
    // (the busiest first, then those being played)
    all.sort_by(|a, b| b.players.len().cmp(&a.players.len()).then((a.state != "playing").cmp(&(b.state != "playing"))));
    let in_lobbies: usize = all.iter().map(|s| s.players.len()).sum();
    let lobbies: Vec<Value> = all
        .iter()
        .take(MAX_LOBBIES)
        .map(|s| {
            let players: Vec<Value> = s.players.iter().take(MAX_PLAYERS).map(|n| json!({"name": n, "players": 1})).collect();
            json!({"kind": "room", "state": s.state, "capacity": s.capacity, "players": players})
        })
        .collect();
    let idle: Vec<Value> = seen.idle.iter().take(MAX_IDLE).map(|n| json!({"name": n, "searching": false})).collect();
    json!({"at": at, "players": {"online": seen.online, "inLobbies": in_lobbies, "searching": 0},
        "lobbies": lobbies, "idle": idle})
}

async fn lobbies(State(shared): Server) -> Response {
    let seen = locked(&shared.lobby).seen();
    answer(StatusCode::OK, &lobbies_json(seen, unix_ms()))
}

async fn player(State(shared): Server, Path(name): Path<String>) -> Response {
    if name.is_empty() || name.len() > MAX_NAME {
        return refused(StatusCode::NOT_FOUND, "no such player");
    }
    let db = shared.db.clone();
    let card = tokio::task::spawn_blocking(move || records::read(&db).and_then(|c| records::card(&c, &name))).await;
    match card {
        Ok(Ok(Some(mut card))) => {
            card["at"] = json!(unix_ms());
            answer(StatusCode::OK, &card)
        }
        Ok(Ok(None)) => refused(StatusCode::NOT_FOUND, "no such player"),
        Ok(Err(e)) => {
            error!("the records: {e}");
            refused(StatusCode::SERVICE_UNAVAILABLE, "try again later")
        }
        Err(e) => {
            error!("the records: {e}");
            refused(StatusCode::SERVICE_UNAVAILABLE, "try again later")
        }
    }
}

/// `GET /status.json`, for anybody: counts only.
pub fn status_router(lobby: Arc<Mutex<Lobby>>, port: u16) -> Router {
    Router::new().route(
        "/status.json",
        get(move || {
            let lobby = lobby.clone();
            async move { answer(StatusCode::OK, &status_json(&locked(&lobby), port)) }
        }),
    )
}

pub fn status_json(lobby: &Lobby, port: u16) -> Value {
    let s = lobby.status();
    let t = lobby.totals();
    let stats = lobby.stats_json(Instant::now(), unix());
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "lobbyPort": port,
        "rooms": s.rooms,
        "players": s.players,
        "playing": s.playing,
        "uptimeSec": stats["uptime_sec"],
        "totals": {
            "roomsCreated": t.rooms_created,
            "playerSessions": t.player_sessions,
            "matches": t.matches,
            "relayPackets": t.relay_packets,
            "peakRooms": t.peak_rooms,
            "peakPlayers": t.peak_players,
            "since": t.first_started_at,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lobby::Shown;
    use axum::http::HeaderValue;

    #[test]
    fn only_the_portal_is_answered() {
        let token = b"a token of the seats".to_vec();
        let mut h = HeaderMap::new();
        assert!(!from_the_portal(&token, &h));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer a token of the seat"));
        assert!(!from_the_portal(&token, &h));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic a token of the seats"));
        assert!(!from_the_portal(&token, &h));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("bearer a token of the seats"));
        assert!(from_the_portal(&token, &h));
        h.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.9"));
        assert!(!from_the_portal(&token, &h), "anybody else, through the HTTPS front");
    }

    #[test]
    fn lobbies_by_gamertag_only() {
        let seen = Seen {
            online: 4,
            lobbies: vec![
                Shown { state: "waiting", capacity: 4, players: vec!["Ann".into()] },
                Shown { state: "playing", capacity: 2, players: vec!["Cy".into(), "Dee".into()] },
                Shown { state: "waiting", capacity: 4, players: vec![] },
            ],
            idle: vec!["Bee".into()],
        };
        let v = lobbies_json(seen, 5);
        assert_eq!(v["at"], 5);
        assert_eq!(v["players"], json!({"online": 4, "inLobbies": 3, "searching": 0}));
        assert_eq!(v["lobbies"].as_array().unwrap().len(), 2);
        assert_eq!(
            v["lobbies"][0],
            json!({"kind": "room", "state": "playing", "capacity": 2,
            "players": [{"name": "Cy", "players": 1}, {"name": "Dee", "players": 1}]})
        );
        assert_eq!(v["idle"], json!([{"name": "Bee", "searching": false}]));
    }

    #[test]
    fn short_tokens_are_refused() {
        let file = std::env::temp_dir().join(format!("partystarsmp-portal-{}", std::process::id()));
        std::fs::write(&file, b"short\n").unwrap();
        assert!(token(file.to_str().unwrap()).is_err());
        std::fs::write(&file, b"sixteen bytes...\r\n").unwrap();
        assert_eq!(token(file.to_str().unwrap()).unwrap(), b"sixteen bytes...");
        std::fs::remove_file(file).unwrap();
    }
}
