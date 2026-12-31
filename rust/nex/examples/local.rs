// SPDX-License-Identifier: AGPL-3.0-only
//! The game server for games on this computer, which lets anyone in: for development only, so it listens on loopback.
//!
//!     cargo run -p partystarsmp-nex --example local -- <cert.pem> <key.pem> [port]
//!
//! With `NEX_RELAY=1` it relays on UDP port 12525. `NEX_NAT_CHECK` names the addresses of the NAT check, `RUST_LOG` the
//! log level, `PARTYSTARSMP_RECORDS_DB` the file with the scores (without it they are forgotten).

use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use partystarsmp_nex::{records::Records, Calls, ACCESS_KEY, GAME_SERVER};

struct Anyone;

impl nex::Accounts for Anyone {
    fn sign_in(&self, _peer: IpAddr, username: &str, _token: &str) -> Option<u64> {
        let mut h = DefaultHasher::new();
        username.hash(&mut h);
        Some(h.finish() & 0x7fff_ffff | 0x1000_0000)
    }

    fn may_play(&self, _pid: u64) -> bool {
        true
    }

    fn friends(&self, _a: u64, _b: u64) -> bool {
        true
    }

    fn searching(&self, pid: u64, want: &nex::types::MatchmakeSession) {
        tracing::info!(pid, "search: {want:?}");
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "nex=debug,partystarsmp_nex=debug,local=info".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [certificate, key, port @ ..] = &args[..] else {
        return Err("usage: local <cert.pem> <key.pem> [port]".into());
    };
    let port = port.first().map_or(Ok(443), |p| p.parse())?;
    let nat_check = std::env::var("NEX_NAT_CHECK").unwrap_or_else(|_| "127.0.0.1:10025,127.0.0.2:10025".into());
    let config = nex::Config {
        access_key: ACCESS_KEY.into(),
        address: "127.0.0.1".into(),
        port,
        nat_check: nat_check.split(',').map(str::parse).collect::<Result<_, _>>()?,
        relay: std::env::var_os("NEX_RELAY").map(|_| nex::relay::Config {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 12525)),
            address: Ipv4Addr::LOCALHOST,
            port: 12525,
            game_server: GAME_SERVER,
        }),
        // A public address equal to the game's own makes it skip ReplaceURL. This one reaches the same sockets.
        public_ip: Some(Ipv4Addr::new(127, 0, 0, 3)),
        max_connections: 64,
        no_common_data: Vec::new(),
        code_alphabet: String::new(),
    };
    let listen = nex::Listen {
        listen: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        certificate: certificate.into(),
        key: key.into(),
    };
    let records = match std::env::var_os("PARTYSTARSMP_RECORDS_DB") {
        Some(file) => Records::open(file.as_ref())?,
        None => Records::in_memory()?,
    };
    let server = nex::Server::bind_with(&config, &listen, Anyone, Some(Box::new(Calls::new(records)))).await?;
    tracing::info!("ready on {}", server.local_addr()?);
    tokio::select! {
        () = server.run() => {}
        r = tokio::signal::ctrl_c() => r?,
    }
    Ok(())
}
