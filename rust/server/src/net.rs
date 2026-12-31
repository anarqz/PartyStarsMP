// SPDX-License-Identifier: AGPL-3.0-or-later
// After OpenSmashMP's rust/server/src/net.rs (GPL-3.0-or-later), by its authors.
//! The sockets: the lobby's UDP port, and HTTP on the sign-in listener.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{interval, timeout, MissedTickBehavior};
use tracing::{debug, warn};

use crate::lobby::{Lobby, Record};
use crate::{locked, unix};

/// An HTTP request and its answer, in all.
const REQUEST_TIME: Duration = Duration::from_secs(10);
const HEADER_TIME: Duration = Duration::from_secs(5);
const SWEEP: Duration = Duration::from_secs(1);

/// The address a request came from (the connection's, or as the HTTPS front names it).
#[derive(Clone, Copy, Debug)]
pub struct From(pub IpAddr);

/// What the lobby has to send, sent; what it has to record, to the records' thread.
fn settle(lobby: &mut Lobby, records: &Sender<Record>) -> Vec<(SocketAddr, Vec<u8>)> {
    for r in lobby.take_records() {
        let _ = records.send(r);
    }
    lobby.take_out()
}

pub async fn datagrams(udp: UdpSocket, lobby: Arc<Mutex<Lobby>>, records: Sender<Record>) {
    let mut sweep = interval(SWEEP);
    sweep.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut buf = vec![0; 65536];
    loop {
        let out = tokio::select! {
            biased; // (a flood of packets must not keep players from timing out)
            _ = sweep.tick() => {
                let mut lobby = locked(&lobby);
                lobby.sweep(Instant::now(), unix());
                settle(&mut lobby, &records)
            }
            got = udp.recv_from(&mut buf) => match got {
                Ok((n, from)) => {
                    let mut lobby = locked(&lobby);
                    lobby.received(&buf[..n], from, Instant::now(), unix());
                    settle(&mut lobby, &records)
                }
                // (Windows: an earlier packet went to a game that had closed)
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => {
                    warn!("UDP: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        for (to, packet) in out {
            if let Err(e) = udp.send_to(&packet, to).await {
                debug!("UDP send: {e}");
            }
        }
    }
}

/// Serves `router` on `tcp`, one connection at a time each in a task.
pub async fn serve(tcp: TcpListener, router: Router) {
    loop {
        match tcp.accept().await {
            Ok((stream, from)) => {
                tokio::spawn(http(stream, from, router.clone()));
            }
            Err(e) => {
                warn!("HTTP: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

pub async fn http(stream: TcpStream, from: SocketAddr, router: Router) {
    let router = router.layer(axum::Extension(From(from.ip())));
    let mut http = hyper::server::conn::http1::Builder::new();
    http.keep_alive(false).timer(TokioTimer::new()).header_read_timeout(HEADER_TIME).max_buf_size(16 * 1024);
    let answer = http.serve_connection(TokioIo::new(stream), TowerToHyperService::new(router));
    let _ = timeout(REQUEST_TIME, answer).await;
}
