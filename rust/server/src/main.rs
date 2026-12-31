// SPDX-License-Identifier: AGPL-3.0-or-later
// Built on NobodyPlaysLonelyNow by anarqz, https://github.com/InfinityMP/NobodyPlaysLonelyNow
// After OpenSmashMP's rust/server/src/main.rs (GPL-3.0-or-later), by its authors.
//! `partystarsmp`: the server, and its records' commands (backup, export, delete).

use std::path::PathBuf;
use std::process::ExitCode;

use partystarsmp_server::{beside, flood, portal, records, Config};

const HELP: &str =
    "PartyStarsMP: Infinity's online server for SuperstarsRecomp: its lobby and relay (UDP, protocol MPLB v1),
signed-in players only.
Built on NobodyPlaysLonelyNow by anarqz, https://github.com/InfinityMP/NobodyPlaysLonelyNow
GNU AGPL, version 3 or later.

partystarsmp --audience URL [options]
partystarsmp backup FILE --db DB      a copy of the records (SQLite online backup: also while the server runs)
partystarsmp export GAMERTAG --db DB  everything kept about a player, as JSON
partystarsmp delete GAMERTAG --db DB  removes a player's rows

The lobby:
  --udp-bind ADDRESS:PORT    where the lobby listens (default 0.0.0.0:8945)
  --db FILE                  the records, an SQLite file (default /var/lib/partystarsmp/partystarsmp.db)
  --require-ticket           only signed-in players play (the default)
  --open                     anybody plays, under the name their game sends (local tests)
  --direct                   PEER_LIST carries players' addresses (default: zeros, all traffic through the server)
  --min-version VERSION      the lowest game version an AUTH may name, e.g. 0.8.0 (default any)
  --max-rooms N              rooms open at once at most (default 64; also 3 an address, 1 an account)
  --flood MODE               a player who floods the server: watch (only logged: \"flooding (watch only): would
                             kick\", \"flooding ended\"), enforce (refused, kicked and timed out: 10 min, 1 h, then
                             24 h) or off; default NEX_FLOOD's value, else watch

Signing in with an Infinity account:
  --audience URL             this server's public https URL, as identity tokens address it (required, unless --open)
  --signin-bind ADDRESS:PORT POST /signin/v1/ticket, GET /status.json and the portal's pages: on this machine only,
                             behind an HTTPS front (default 127.0.0.1:7320)
  --identity URL             the Identity Provider (default https://id.infinitymp.dev)
  --also-issuer URL          another public URL of the same Identity Provider; may be given more than once, and
                             replaces the default (https://id.anarqz.dev)
  --ticket-secret-file FILE  what lobby tickets are signed with, 16 bytes or more; made (32 random bytes) if
                             missing (default lobby.secret beside --db)
  --ticket-minutes N         how long a lobby ticket, and a sign-in by address, lasts (default 10)
  --portal-token-file FILE   the official seats' stats token: with it, the Infinity portal reads
                             GET /seat/v1/lobbies and GET /seat/v1/players/GAMERTAG

Listing at a Beholder (off without --beholder):
  --beholder URL             the Beholder (e.g. https://beholder.infinitymp.dev)
  --endpoint URL             this server's public https URL (required with --beholder)
  --name TEXT                the server's name there (default PartyStarsMP)
  --region TEXT              its region there (default sa-east)
  --capacity N               players at most, as listed (default 1000)
  --beholder-key FILE        the listing's key, made the first time (default beholder.key beside --db)

RUST_LOG sets what is logged (default info).";

const DB: &str = "/var/lib/partystarsmp/partystarsmp.db";

/// A URL a setting takes: https, or http on this machine (tests).
fn url(name: &str, value: &str) -> Result<String, String> {
    let ok = value.starts_with("https://") || value.starts_with("http://127.0.0.1") || value.starts_with("http://localhost");
    if !ok || value.contains(char::is_whitespace) {
        return Err(format!("{name}: an https:// URL, not {value}"));
    }
    Ok(value.trim_end_matches('/').to_string())
}

fn read<T: std::str::FromStr>(name: &str, value: &str) -> Result<T, String> {
    value.parse().map_err(|_| format!("{name}: not a value it takes: {value}"))
}

fn settings(args: impl IntoIterator<Item = String>) -> Result<Config, String> {
    let mut c = Config::new(DB);
    if let Ok(mode) = std::env::var("NEX_FLOOD") {
        c.lobby.flood = mode.parse().unwrap_or_default();
    }
    let (mut secret_file, mut also) = (None, None::<Vec<String>>);
    let mut args = args.into_iter();
    while let Some(name) = args.next() {
        match name.as_str() {
            "--open" => c.lobby.require_ticket = false,
            "--require-ticket" => c.lobby.require_ticket = true,
            "--direct" => c.lobby.direct = true,
            _ => {
                let value = args.next().ok_or_else(|| format!("{name}: its value is missing"))?;
                match name.as_str() {
                    "--udp-bind" => c.udp_bind = read(&name, &value)?,
                    "--signin-bind" => c.signin_bind = read(&name, &value)?,
                    "--db" => c.db = value.into(),
                    "--ticket-secret-file" => secret_file = Some(PathBuf::from(value)),
                    "--ticket-minutes" => c.ticket_minutes = read(&name, &value)?,
                    "--min-version" => c.lobby.min_version = Some(value),
                    "--max-rooms" => c.lobby.max_rooms = read(&name, &value)?,
                    "--flood" => c.lobby.flood = read::<flood::Mode>(&name, &value)?,
                    "--identity" => c.identity = url(&name, &value)?,
                    "--also-issuer" => also.get_or_insert_with(Vec::new).push(url(&name, &value)?),
                    "--audience" => c.audience = Some(url(&name, &value)?),
                    "--portal-token-file" => c.portal_token = Some(portal::token(&value)?),
                    "--beholder" => c.beholder = Some(url(&name, &value)?),
                    "--endpoint" => c.endpoint = Some(url(&name, &value)?),
                    "--name" => c.name = value,
                    "--region" => c.region = value,
                    "--capacity" => c.capacity = read(&name, &value)?,
                    "--beholder-key" => c.beholder_key = Some(value.into()),
                    _ => return Err(format!("{name}: no such option (--help lists them)")),
                }
            }
        }
    }
    c.ticket_secret_file = secret_file.unwrap_or_else(|| beside(&c.db, "lobby.secret"));
    if let Some(also) = also {
        c.also = also;
    }
    if c.lobby.require_ticket && c.audience.is_none() {
        return Err("--audience is required: players sign in with tokens addressed to this server (or --open)".into());
    }
    if !c.signin_bind.ip().is_loopback() {
        return Err("--signin-bind: on this machine only (127.0.0.1): it takes identity tokens".into());
    }
    if !(1..=60).contains(&c.ticket_minutes) {
        return Err("--ticket-minutes: from 1 to 60".into());
    }
    if c.lobby.max_rooms == 0 {
        return Err("--max-rooms: 1 at least".into());
    }
    if c.beholder.is_some() && c.endpoint.is_none() {
        return Err("--beholder needs --endpoint: what players reach".into());
    }
    Ok(c)
}

/// `backup FILE`, `export GAMERTAG` or `delete GAMERTAG`, with `--db`.
fn command(what: &str, args: &[String]) -> Result<(), String> {
    let (mut target, mut db) = (None, PathBuf::from(DB));
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--db" => db = it.next().ok_or("--db: its value is missing")?.into(),
            _ if target.is_none() => target = Some(a.clone()),
            _ => return Err(format!("{a}: not taken by {what}")),
        }
    }
    let target = target.ok_or_else(|| format!("{what}: what? (--help)"))?;
    if !db.exists() {
        return Err(format!("no records at {}", db.display()));
    }
    match what {
        "backup" => {
            records::backup(&db, target.as_ref()).map_err(|e| format!("backup: {e}"))?;
            eprintln!("backed up to {target}");
        }
        "export" => {
            let c = records::read(&db).map_err(|e| e.to_string())?;
            let v = records::export(&c, &target).map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        }
        _ => {
            let mut c = records::open(&db).map_err(|e| e.to_string())?;
            let n = records::delete(&mut c, &target).map_err(|e| e.to_string())?;
            eprintln!("deleted {n} account(s) named {target}");
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if let Some(what) = args.first().filter(|a| ["backup", "export", "delete"].contains(&a.as_str())) {
        return match command(what, &args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("partystarsmp {what}: {why}");
                ExitCode::FAILURE
            }
        };
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    // (colours only on a terminal, and never with NO_COLOR: a service manager's journal gets plain lines)
    let colour = std::io::IsTerminal::is_terminal(&std::io::stdout()) && std::env::var_os("NO_COLOR").is_none();
    tracing_subscriber::fmt().with_env_filter(filter).with_ansi(colour).with_writer(std::io::stdout).init();
    let run = async {
        let running = partystarsmp_server::start(settings(args)?).await?;
        stopped().await;
        tracing::info!("stopping");
        running.stop().await;
        Ok::<(), String>(())
    };
    match run.await {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("partystarsmp: {why}");
            ExitCode::FAILURE
        }
    }
}

/// Ctrl+C, or a service manager's SIGTERM.
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(args: &[&str]) -> Result<Config, String> {
        settings(args.iter().map(ToString::to_string))
    }

    #[test]
    fn options() {
        assert!(with(&[]).is_err(), "no audience");
        let c = with(&["--open"]).unwrap();
        assert_eq!(c.udp_bind, "0.0.0.0:8945".parse().unwrap());
        assert_eq!(c.signin_bind, "127.0.0.1:7320".parse().unwrap());
        assert_eq!(c.also, ["https://id.anarqz.dev"]);
        assert_eq!(c.ticket_secret_file, PathBuf::from("/var/lib/partystarsmp/lobby.secret"));
        assert!(!c.lobby.require_ticket && !c.lobby.direct);
        let c = with(&[
            "--audience",
            "https://partystarsmp.example.net/",
            "--db",
            "x/p.db",
            "--direct",
            "--also-issuer",
            "https://a.example.net",
            "--flood",
            "enforce",
            "--max-rooms",
            "5",
            "--min-version",
            "0.8.0",
        ])
        .unwrap();
        assert_eq!(c.audience.as_deref(), Some("https://partystarsmp.example.net"));
        assert_eq!(c.ticket_secret_file, PathBuf::from("x").join("lobby.secret"));
        assert_eq!(c.also, ["https://a.example.net"]);
        assert_eq!((c.lobby.flood, c.lobby.max_rooms, c.lobby.direct), (flood::Mode::Enforce, 5, true));
        for bad in [
            &["--open", "--udp-bind"][..],
            &["--open", "--udp-bind", "x"],
            &["--open", "--signin-bind", "0.0.0.0:7320"],
            &["--open", "--audience", "http://example.net"],
            &["--open", "--flood", "kick"],
            &["--open", "--beholder", "https://b.example.net"],
            &["--open", "--ticket-minutes", "0"],
            &["--open", "--nope", "1"],
        ] {
            assert!(with(bad).is_err(), "{bad:?}");
        }
    }
}
