// SPDX-License-Identifier: AGPL-3.0-or-later
// Copied from OpenSmashMP's rust/server/src/beholder.rs (GPL-3.0-or-later), by its authors (after Diablo3MP's
// announce.rs). The format: InfinityMP/beholder, docs/API.md (v2).
//! Lists this server at a Beholder, where players' launchers find it: a signed announcement every 30 seconds, as game
//! `partystarsmp`.
//!
//! The listing is the server's own Ed25519 key, kept in a file beside its records (made the first time, never
//! logged). Its id, the public key in URL-safe base64, is what a Beholder's operator names to mark the server official.
//! The announcement says how many players are here, and in `meta` (only these keys: the Beholder refuses others):
//! `rooms` (rooms open), `playing` (players in a confirmed match now) and `lobbyPort` (the UDP port of the lobby, at
//! the host of `endpoint`).

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use tracing::{info, warn};

use crate::lobby::{Lobby, Status};
use crate::{locked, unix, write_private};

pub const GAME: &str = "partystarsmp";
const EVERY: Duration = Duration::from_secs(30);
const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Settings {
    /// The Beholder's base URL.
    pub url: String,
    pub name: String,
    pub region: String,
    /// What players reach: `https://host`, the host the lobby is on.
    pub endpoint: String,
    /// The Identity Provider its players sign in with.
    pub identity: String,
    pub capacity: u32,
    pub port: u16,
}

pub struct Listing {
    key: SigningKey,
    s: Settings,
}

impl Listing {
    /// The listing whose key is in `key_file`, made now when there is none.
    pub fn open(key_file: &Path, s: Settings) -> Result<Listing, String> {
        let shown = key_file.display();
        if !key_file.exists() {
            let seed: [u8; 32] = rand::random();
            write_private(key_file, &seed).map_err(|e| format!("cannot write {shown}: {e}"))?;
            info!(file = %shown, "a new key for the Beholder");
        }
        let seed = std::fs::read(key_file).map_err(|e| format!("cannot read {shown}: {e}"))?;
        let seed: [u8; 32] = seed.try_into().map_err(|_| format!("{shown} holds no key (32 bytes)"))?;
        Ok(Listing { key: SigningKey::from_bytes(&seed), s })
    }

    /// The listing's id at the Beholder: what its operator names in `official_keys`.
    pub fn id(&self) -> String {
        B64URL.encode(self.key.verifying_key().as_bytes())
    }

    /// The announcement and its signature.
    fn signed(&self, s: Status, now: u64) -> (String, String) {
        let body = json!({
            "publicKey": B64.encode(self.key.verifying_key().as_bytes()),
            "issuedAt": now,
            "name": self.s.name,
            "region": self.s.region,
            "version": env!("CARGO_PKG_VERSION"),
            "players": s.players.min(self.s.capacity as usize),
            "capacity": self.s.capacity,
            "endpoint": self.s.endpoint,
            "identity": self.s.identity,
            "meta": {"rooms": s.rooms, "playing": s.playing, "lobbyPort": self.s.port},
        })
        .to_string();
        let signature = self.key.sign(format!("beholder-v2\nannounce\n{GAME}\n\n{body}").as_bytes());
        (body, B64.encode(signature.to_bytes()))
    }

    /// Runs for good.
    pub async fn keep(self, lobby: Arc<Mutex<Lobby>>) {
        let http = reqwest::Client::builder().timeout(TIMEOUT).build().expect("an HTTP client");
        let url = format!("{}/v2/{GAME}/announce", self.s.url.trim_end_matches('/'));
        let mut last = None;
        let mut every = tokio::time::interval(EVERY);
        loop {
            every.tick().await;
            let status = locked(&lobby).status();
            let (body, signature) = self.signed(status, unix());
            let sent = http
                .post(&url)
                .header("Content-Type", "application/json")
                .header("Beholder-Signature", signature)
                .body(body)
                .send()
                .await;
            let state = match sent {
                Ok(answer) if answer.status().is_success() => "listed".to_string(),
                Ok(answer) => {
                    let code = answer.status().as_u16();
                    format!("refused: {code} {}", answer.text().await.unwrap_or_default())
                }
                Err(e) => format!("no answer: {e}"),
            };
            if last.as_ref() != Some(&state) {
                if state == "listed" {
                    info!(id = self.id(), "beholder: listed");
                } else {
                    warn!("beholder: {state}");
                }
                last = Some(state);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    fn settings() -> Settings {
        Settings {
            url: "https://beholder.example.net".into(),
            name: "PartyStarsMP".into(),
            region: "sa-east".into(),
            endpoint: "https://partystarsmp.example.net".into(),
            identity: "https://id.example.net".into(),
            capacity: 1000,
            port: 8945,
        }
    }

    #[test]
    fn announcements_are_signed() {
        let dir = std::env::temp_dir().join(format!("partystarsmp-beholder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("beholder.key");
        let l = Listing::open(&file, settings()).unwrap();
        let again = Listing::open(&file, settings()).unwrap();
        assert_eq!(l.id(), again.id(), "the same key from its file");
        assert_eq!(l.id().len(), 43);

        let (body, signature) = l.signed(Status { players: 3, rooms: 2, playing: 2 }, 1_800_000_000);
        let message = format!("beholder-v2\nannounce\npartystarsmp\n\n{body}");
        let public: [u8; 32] = B64URL.decode(l.id()).unwrap().try_into().unwrap();
        let signature: [u8; 64] = B64.decode(signature).unwrap().try_into().unwrap();
        VerifyingKey::from_bytes(&public).unwrap().verify(message.as_bytes(), &Signature::from_bytes(&signature)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["meta"], json!({"rooms": 2, "playing": 2, "lobbyPort": 8945}), "only the registered keys");
        assert_eq!((v["players"].as_u64(), v["version"].as_str()), (Some(3), Some(env!("CARGO_PKG_VERSION"))));
        assert_eq!(v["endpoint"], "https://partystarsmp.example.net");

        std::fs::write(&file, b"short").unwrap();
        assert!(Listing::open(&file, settings()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
