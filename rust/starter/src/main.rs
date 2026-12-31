// SPDX-License-Identifier: AGPL-3.0-or-later
//! Starts SuperstarsRecomp online on a PartyStarsMP server, with the player's Infinity account.
//!
//!   partystarsmp-play play --install <folder> [--settings <file>]
//!
//! The settings file (settings.ini next to this program if not given) is written by the Infinity Launcher before each
//! start, "key = value" lines:
//!   server    the PartyStarsMP server, https://<host>
//!   identity  the Identity Provider the player's account is at
//!   pin_name  the player's gamertag
//!   pin       this device's key for it
//!
//! The game itself is the unmodified recomp release: it speaks its own lobby protocol and knows nothing of Infinity.
//! So this program signs the player in for it. It asks the Identity Provider for a token addressed to the server and
//! swaps it for a lobby ticket (`POST /signin/v1/ticket`), always over IPv4, which is how the game reaches the lobby.
//! The server then takes this computer's internet address as that player's for the ticket's life, and the game's rooms
//! from that address are played under the gamertag. It is renewed here while the game runs.
//!
//! The game is pointed at the server's lobby (<host>:<UDP port from its /status.json>) through its own settings file,
//! data/pc-settings.ini (`lobby_server`, `online_mode=0`: the relay). Without a settings file, an account or an answer,
//! the game starts as it is. play ends with the game's exit code.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::error::Error;
use std::ffi::OsString;
use std::path::{absolute, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

type Res<T> = Result<T, Box<dyn Error>>;

/// What the settings file says. "key = value" lines; ';' and '#' start a comment line.
struct Settings(String);

impl Settings {
    fn get(&self, key: &str) -> Option<&str> {
        let lines = self.0.trim_start_matches('\u{feff}').lines().map(str::trim).filter(|l| !l.starts_with([';', '#']));
        let mut pairs = lines.filter_map(|l| l.split_once('='));
        pairs.find(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().trim_matches('"')).filter(|v| !v.is_empty())
    }

    fn need(&self, key: &str) -> Result<&str, String> {
        self.get(key).ok_or_else(|| format!("the settings file has no {key}"))
    }
}

/// Everything a sign-in needs.
#[derive(Clone)]
struct Account {
    server: String,
    identity: String,
    name: String,
    key: String,
}

/// A sign-in at the server: until when it holds (unix seconds), and under which gamertag.
struct Ticket {
    expires: u64,
    name: String,
}

fn unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// IPv4 only: the server takes the address a sign-in comes from as the player's, and the game's UDP is IPv4.
fn agent() -> ureq::Agent {
    let v4 = |at: &str| -> std::io::Result<Vec<std::net::SocketAddr>> {
        Ok(std::net::ToSocketAddrs::to_socket_addrs(at)?.filter(std::net::SocketAddr::is_ipv4).collect())
    };
    ureq::AgentBuilder::new()
        .resolver(v4)
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
}

/// The error a service gives, in a line a launcher can show.
fn failed(what: &str, e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(status, answer) => {
            let v: Value = answer.into_json().unwrap_or_default();
            let code = v["error"]["code"].as_str().or(v["error"].as_str()).unwrap_or("");
            let why: String = v["error"]["message"].as_str().unwrap_or("").chars().take(200).collect();
            format!("{what}: {status} {code} {why}").trim_end().to_string()
        }
        ureq::Error::Transport(t) => format!("{what}: {}", t.kind()),
    }
}

fn post(http: &ureq::Agent, url: &str, bearer: Option<&str>, body: Option<Value>) -> Result<Value, String> {
    let mut r = http.post(url);
    if let Some(t) = bearer {
        r = r.set("Authorization", &format!("Bearer {t}"));
    }
    let sent = match body {
        Some(b) => r.send_json(b),
        None => r.call(),
    };
    sent.map_err(|e| failed(url, e))?.into_json().map_err(|e| format!("{url}: {e}"))
}

/// Infinity sign-in, then the server's lobby ticket.
fn sign_in(a: &Account) -> Result<Ticket, String> {
    let http = agent();
    let id = a.identity.trim_end_matches('/');
    let presence = post(&http, &format!("{id}/identity/v1/presence"), None, Some(json!({"name": a.name, "pin": a.key})))?;
    let presence = presence["token"].as_str().ok_or("the Identity Provider gave no sign-in")?.to_string();
    let token = post(&http, &format!("{id}/identity/v1/tokens"), Some(&presence), Some(json!({"aud": a.server})));
    // (this sign-in was only for the token: the launcher keeps its own, which says the player is online)
    let _ = http.delete(&format!("{id}/identity/v1/presence")).set("Authorization", &format!("Bearer {presence}")).call();
    let token = token?["token"].as_str().ok_or("the Identity Provider gave no token")?.to_string();
    let t = post(&http, &format!("{}/signin/v1/ticket", a.server), Some(&token), None)?;
    t["ticket"].as_str().ok_or("the server gave no ticket")?;
    Ok(Ticket {
        expires: t["expires"].as_u64().unwrap_or(unix() + 600),
        name: t["name"].as_str().unwrap_or(&a.name).into(),
    })
}

/// The server's lobby: its host, and the UDP port its /status.json names.
fn lobby(server: &str) -> Result<String, String> {
    let host = server.strip_prefix("https://").ok_or("server must be https://<host>")?;
    let host = host.split('/').next().unwrap_or(host);
    let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
    let url = format!("{server}/status.json");
    let status: Value = agent().get(&url).call().map_err(|e| failed(&url, e))?.into_json().map_err(|e| e.to_string())?;
    let port = status["lobbyPort"].as_u64().filter(|p| (1..=65535).contains(p)).ok_or("the server names no lobby port")?;
    Ok(format!("{host}:{port}"))
}

/// `text` with each `key=value` line of `set` replaced, or added at the end. The game writes this file as `key=value`.
fn with_keys(text: &str, set: &[(&str, &str)]) -> String {
    let mut done = vec![false; set.len()];
    let mut out = String::with_capacity(text.len() + 64);
    for line in text.lines() {
        let key = line.split_once('=').map(|(k, _)| k.trim());
        match set.iter().position(|(k, _)| Some(*k) == key) {
            Some(i) => {
                if !done[i] {
                    out += &format!("{}={}\n", set[i].0, set[i].1);
                }
                done[i] = true;
            }
            None => {
                out += line;
                out.push('\n');
            }
        }
    }
    for (i, (k, v)) in set.iter().enumerate() {
        if !done[i] {
            out += &format!("{k}={v}\n");
        }
    }
    out
}

/// `"text"` as C++'s std::quoted writes it.
fn quoted(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// The end (exclusive) of the quoted string that starts at `at` in `line`.
fn quoted_end(line: &str, at: usize) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in line[at + 1..].char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => return Some(at + 1 + i + 1),
            _ => {}
        }
    }
    None
}

/// The game's profiles (data/user/profiles.txt: a "SUPERWONDERS_PROFILES_1 <selected> <count>" line, then one
/// `<hi> <lo> "<name>" "<icon>"` line each) with the selected one named `name`. Other players see that name in their
/// game, so online it is the gamertag, never this computer's name (the game's own default). None: left as it is.
fn named_profiles(text: &str, name: &str) -> Option<String> {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let header: Vec<&str> = lines.first()?.split_whitespace().collect();
    if header.len() != 3 || header[0] != "SUPERWONDERS_PROFILES_1" {
        return None;
    }
    let (selected, count): (usize, usize) = (header[1].parse().ok()?, header[2].parse().ok()?);
    let selected = if selected < count { selected } else { 0 };
    let line = lines.get_mut(1 + selected)?;
    let start = line.find('"')?;
    let end = quoted_end(line, start)?;
    *line = format!("{}{}{}", &line[..start], quoted(name), &line[end..]);
    Some(lines.join("\n") + "\n")
}

/// Names the player's profile after their gamertag. A first start (no profiles yet) gets a new profile so named, unless
/// saves from before profiles are there: the game itself moves those into its first profile.
fn name_profile(data: &Path, name: &str) -> std::io::Result<()> {
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    if name.is_empty() || name.len() > 31 {
        return Ok(());
    }
    let file = data.join("user").join("profiles.txt");
    let after = match std::fs::read_to_string(&file) {
        Ok(before) => match named_profiles(&before, &name) {
            Some(after) if after != before => after,
            _ => return Ok(()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !data.join("user").join("save").exists() => {
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).map_err(|e| std::io::Error::other(e.to_string()))?;
            id[0] |= 1; // (never all zeros)
            let hi = u64::from_le_bytes(id[..8].try_into().unwrap());
            let lo = u64::from_le_bytes(id[8..].try_into().unwrap());
            format!("SUPERWONDERS_PROFILES_1 0 1\n{hi:x} {lo:x} {} \"\"\n", quoted(&name))
        }
        Err(_) => return Ok(()),
    };
    std::fs::create_dir_all(file.parent().unwrap())?;
    let part = file.with_extension("txt.part");
    std::fs::write(&part, after)?;
    std::fs::rename(&part, &file).or_else(|_| {
        // (Windows: no rename over a file)
        std::fs::remove_file(&file)?;
        std::fs::rename(&part, &file)
    })
}

/// Points the game's own settings at the lobby.
fn point_at(settings: &Path, lobby: &str) -> std::io::Result<()> {
    let before = std::fs::read_to_string(settings).unwrap_or_default();
    let after = with_keys(&before, &[("lobby_server", lobby), ("online_mode", "0")]);
    if after != before {
        if let Some(dir) = settings.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(settings, after)?;
    }
    Ok(())
}

/// When to renew a ticket that holds until `expires`: 3 minutes before, at least a minute from now.
fn renew_in(expires: u64, now: u64) -> Duration {
    Duration::from_secs(expires.saturating_sub(now).saturating_sub(180).max(60))
}

/// "--name value" or "--name=value"
struct Args(Vec<(String, OsString)>);

impl Args {
    fn read(mut list: impl Iterator<Item = OsString>) -> Result<Args, String> {
        let mut found = Vec::new();
        while let Some(a) = list.next() {
            let text = a.to_string_lossy().into_owned();
            let name = text.strip_prefix("--").ok_or_else(|| format!("{text}: not an option"))?;
            let (name, value) = match name.split_once('=') {
                Some((n, v)) => (n.to_string(), OsString::from(v)),
                None => (name.to_string(), list.next().ok_or_else(|| format!("--{name} needs a value"))?),
            };
            found.push((name, value));
        }
        Ok(Args(found))
    }

    fn path(&self, name: &str) -> Option<&Path> {
        self.0.iter().find(|(n, v)| n == name && !v.is_empty()).map(|(_, v)| Path::new(v))
    }
}

/// The account in the settings file, or why there is none.
fn account(file: &Path) -> Res<Account> {
    let s = Settings(std::fs::read_to_string(file).map_err(|e| format!("the settings file: {e}"))?);
    let server = s.need("server")?.trim_end_matches('/').to_string();
    if !server.starts_with("https://") {
        return Err("server must be https://<host>".into());
    }
    let identity = s.get("identity").unwrap_or("https://id.infinitymp.dev").trim_end_matches('/').to_string();
    Ok(Account { server, identity, name: s.need("pin_name")?.into(), key: s.need("pin")?.into() })
}

/// The recomp's program in the install folder.
fn game(install: &Path) -> Res<PathBuf> {
    // (Linux: the release's AppImage, unpacked by the launcher; its AppRun would open the recomp's own front end)
    let names: &[&str] = if cfg!(windows) { &["mps.exe"] } else { &["usr/bin/mps", "mps"] };
    names.iter().map(|n| install.join(n)).find(|p| p.exists()).ok_or_else(|| format!("{} is not in {}", names[0], install.display()).into())
}

fn play(args: &Args) -> Res<i32> {
    let install = absolute(args.path("install").ok_or("play needs --install")?)?;
    let data = install.join("data");
    let program = std::env::current_exe()?;
    let file = args.path("settings").map_or(Ok(program.with_file_name("settings.ini")), absolute)?;

    let mut command = Command::new(game(&install)?);
    command.arg("--play").current_dir(&install).env("NX_DATA_ROOT", &data).stdin(Stdio::null());

    let online = account(&file).and_then(|a| {
        let lobby = lobby(&a.server)?;
        let t = sign_in(&a)?;
        point_at(&data.join("pc-settings.ini"), &lobby)?;
        name_profile(&data, &t.name)?;
        Ok((a, lobby, t))
    });
    let renewing = Arc::new(AtomicBool::new(true));
    match online {
        Ok((a, lobby, t)) => {
            println!("online as {} on {}", t.name, a.server);
            command.env("NX_LOBBY_SERVER", &lobby);
            let still = renewing.clone();
            std::thread::spawn(move || {
                let mut wait = renew_in(t.expires, unix());
                while still.load(Ordering::Relaxed) {
                    std::thread::sleep(wait);
                    if !still.load(Ordering::Relaxed) {
                        break;
                    }
                    wait = match sign_in(&a) {
                        Ok(t) => renew_in(t.expires, unix()),
                        Err(e) => {
                            println!("ticket not renewed: {e}");
                            Duration::from_secs(30)
                        }
                    };
                }
            });
        }
        Err(e) => println!("playing offline: {e}"),
    }
    let code = command.status()?.code().unwrap_or(1);
    renewing.store(false, Ordering::Relaxed);
    Ok(code)
}

fn main() {
    let mut list = std::env::args_os().skip(1);
    let what = list.next().unwrap_or_default();
    let done = Args::read(list).map_err(Into::into).and_then(|args| match what.to_str() {
        Some("play") => play(&args),
        _ => Err("usage: partystarsmp-play play --install <folder> [--settings <file>]".into()),
    });
    std::process::exit(done.unwrap_or_else(|e| {
        println!("{e}");
        1
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings() {
        let s = Settings("\u{feff}; a comment\nserver = https://a.example \npin_name=\"Ann\"\npin=\n".into());
        assert_eq!(s.get("server"), Some("https://a.example"));
        assert_eq!(s.get("pin_name"), Some("Ann"));
        assert_eq!(s.get("pin"), None);
        assert!(s.need("identity").is_err());
    }

    #[test]
    fn options() {
        let read = |a: &[&str]| Args::read(a.iter().map(OsString::from));
        let a = read(&["--install", "C:\\My Games", "--settings=D:\\a=b.ini"]).unwrap();
        assert_eq!(a.path("install"), Some(Path::new("C:\\My Games")));
        assert_eq!(a.path("settings"), Some(Path::new("D:\\a=b.ini")));
        assert!(read(&["--install"]).is_err() && read(&["install"]).is_err());
    }

    #[test]
    fn game_settings() {
        let before = "vsync=1\nlobby_server=77.113.253.141:49153\nonline_mode=1\nfullscreen=0";
        let after = with_keys(before, &[("lobby_server", "h.example:49153"), ("online_mode", "0")]);
        assert_eq!(after, "vsync=1\nlobby_server=h.example:49153\nonline_mode=0\nfullscreen=0\n");
        assert_eq!(with_keys("", &[("online_mode", "0")]), "online_mode=0\n");
    }

    #[test]
    fn profiles() {
        let before = "SUPERWONDERS_PROFILES_1 1 2\n1a 2b \"DESKTOP-ABC\" \"\"\n3c 4d \"Old \\\"Q\\\" Name\" \"icon.jpg\"\n";
        let after = named_profiles(before, "Ann").unwrap();
        assert_eq!(after, "SUPERWONDERS_PROFILES_1 1 2\n1a 2b \"DESKTOP-ABC\" \"\"\n3c 4d \"Ann\" \"icon.jpg\"\n");
        assert_eq!(quoted("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert!(named_profiles("garbage", "Ann").is_none());
        assert!(named_profiles("SUPERWONDERS_PROFILES_1 0 1\n", "Ann").is_none());
    }

    #[test]
    fn renewal() {
        assert_eq!(renew_in(1000 + 600, 1000), Duration::from_secs(420));
        assert_eq!(renew_in(1000 + 100, 1000), Duration::from_secs(60));
        assert_eq!(renew_in(10, 1000), Duration::from_secs(60));
    }
}
