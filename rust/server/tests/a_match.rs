// SPDX-License-Identifier: AGPL-3.0-or-later
//! The server on 127.0.0.1, with a stand-in Identity Provider: two players sign in over HTTP, and their v1 games
//! (which send no ticket) create and join a room, relay both ways, and a confirmed match is recorded.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use identity_token::Issuer;
use partystarsmp_server::{wire, Config};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const ME: &str = "https://partystarsmp.example.net";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An Identity Provider that only says its keys (and has no seat check).
fn identity_provider(tcp: TcpListener, keys: Value) {
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp.accept().await else { continue };
            let keys = keys.to_string();
            tokio::spawn(async move {
                let mut buf = vec![0; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                let answer = if request.starts_with("GET /identity/v1/keys") {
                    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{keys}", keys.len())
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = s.write_all(answer.as_bytes()).await;
            });
        }
    });
}

/// (status, body) of an HTTP request.
async fn http(at: SocketAddr, request: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(at).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    timeout(Duration::from_secs(10), s.read_to_end(&mut answer)).await.expect("in time").unwrap();
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").expect("an answer");
    (head[9..12].parse().unwrap(), serde_json::from_str(body).unwrap_or(Value::Null))
}

async fn next(s: &UdpSocket, kind: u8) -> Vec<u8> {
    let mut buf = vec![0; 4096];
    loop {
        let n = timeout(Duration::from_secs(3), s.recv(&mut buf)).await.expect("an answer").unwrap();
        if buf[4] == kind {
            return buf[..n].to_vec();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_players_sign_in_and_play_a_confirmed_match() {
    let dir = Dir(std::env::temp_dir().join(format!("partystarsmp-it-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    // the stand-in Identity Provider: its issuer is its own URL
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_url = format!("http://{}", tcp.local_addr().unwrap());
    let issuer = Issuer::new(idp_url.clone(), "k1", SigningKey::from_bytes(&[9; 32]), 600);
    identity_provider(tcp, json!({"issuer": idp_url, "keys": [{"kid": "k1", "publicKey": issuer.public_key_b64()}]}));

    let db = dir.0.join("partystarsmp.db");
    let mut c = Config::new(&db);
    c.udp_bind = "127.0.0.1:0".parse().unwrap();
    c.signin_bind = "127.0.0.1:0".parse().unwrap();
    c.identity = idp_url.clone();
    c.also = vec![];
    c.audience = Some(ME.into());
    let server = partystarsmp_server::start(c).await.unwrap();
    assert!(dir.0.join("lobby.secret").exists(), "the ticket secret, made");

    // two players sign in from this machine (one public address, as behind one router)
    let now = partystarsmp_server::unix();
    for (uid, name) in [("0123456789abcdef0123456789abcdef", "Ann"), ("fedcba9876543210fedcba9876543210", "Bee")] {
        let token = issuer.sign(&name.to_lowercase(), uid, name, ME, now);
        let request = format!(
            "POST /signin/v1/ticket HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\n\r\n"
        );
        let (code, body) = http(server.http, &request).await;
        assert_eq!((code, &body["name"]), (200, &json!(name)), "{body}");
    }
    let (code, _) = http(server.http, "GET /seat/v1/lobbies HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert_eq!(code, 404, "no portal token: no portal");

    // their games, v1: no ticket, a name each
    let ann = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bee = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    ann.connect(server.udp).await.unwrap();
    bee.connect(server.udp).await.unwrap();
    ann.send(&wire::create_room(1, 4, "Ann", false)).await.unwrap();
    let (status, slot, code, _, _) = wire::read_room_joined(&next(&ann, wire::ROOM_JOINED).await).unwrap();
    assert_eq!((status, slot), (wire::JOINED, 0));
    bee.send(&wire::join_room(2, &code, "Bee")).await.unwrap();
    assert_eq!(wire::read_room_joined(&next(&bee, wire::ROOM_JOINED).await).unwrap().0, wire::JOINED);
    let peers = wire::read_peer_list(&next(&bee, wire::PEER_LIST).await).unwrap();
    assert!(peers.iter().all(|p| p.ip == [0; 4] && p.port == 0), "relay only: no address");

    for i in 0..25u8 {
        ann.send(&wire::relay_from_game(wire::UDP_RELAY, 1, 1, &[1, 0, 2, 0, i])).await.unwrap();
        assert_eq!(next(&bee, wire::UDP_RELAY).await, wire::relay(wire::UDP_RELAY, 1, 1, 0, &[1, 0, 2, 0, i]));
        bee.send(&wire::relay_from_game(wire::LDN_RELAY, 2, wire::ALL, &[i; 40])).await.unwrap();
        assert_eq!(next(&ann, wire::LDN_RELAY).await, wire::relay(wire::LDN_RELAY, 2, wire::ALL, 1, &[i; 40]));
    }

    let (code, status) = http(server.http, "GET /status.json HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert_eq!(code, 200);
    assert_eq!((&status["rooms"], &status["players"], &status["playing"]), (&json!(1), &json!(2), &json!(2)));
    assert_eq!(status["lobbyPort"], json!(server.udp.port()));
    assert_eq!(status["version"], json!(env!("CARGO_PKG_VERSION")));
    assert!(!status.to_string().contains("Ann"), "counts only");

    server.stop().await;
    let rows = rusqlite::Connection::open(&db).unwrap();
    let (matches, ended, players): (i64, i64, i64) = rows
        .query_row("SELECT COUNT(*), COUNT(ended_at), COALESCE(SUM(players), 0) FROM matches", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!((matches, ended, players), (1, 1, 2), "one confirmed match of two, closed at the stop");
    let names: Vec<(String, i64)> = rows
        .prepare("SELECT a.name, a.matches FROM match_players p JOIN accounts a ON a.uid = p.uid ORDER BY a.name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(names, [("Ann".to_string(), 1), ("Bee".to_string(), 1)]);
    let open: i64 = rows.query_row("SELECT COUNT(*) FROM rooms WHERE closed_at IS NULL", [], |r| r.get(0)).unwrap();
    assert_eq!(open, 0, "rooms closed at the stop");
}
