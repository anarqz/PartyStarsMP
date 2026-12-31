// SPDX-License-Identifier: AGPL-3.0-or-later
// After SuperstarsRecomp's tools/lobby_server.py (MPLB v1), whose behaviour it keeps; the sign-in, flooding and
// barring follow OpenSmashMP's rust/lobby (GPL-3.0-or-later).
//! The lobby and relay, without any socket or clock: a datagram and the time in, packets to send and records out.
//!
//! Rooms have a 6-character code and 2 to 4 players in slots 0 to 3; slot 0 is the host, and the room closes when the
//! host leaves. Members relay the game's packets to each other by slot (LDN_RELAY, UDP_RELAY; 0xFF: all the others).
//!
//! **Who a player is.** A UDP address is *bound* to an Infinity account (its id, gamertag and the game's version) in
//! one of two ways:
//! - AUTH, with a lobby ticket (`ticket.rs`): for clients that send one; version as the client says.
//! - Sign-in by address, for the game as it is released, which speaks v1 only: `POST /signin/v1/ticket` (the starter
//!   calls it) *authorizes* the caller's public IP for that account until its ticket expires. A CREATE_ROOM or
//!   JOIN_ROOM from an unbound address at that IP binds it (version [`V1`]) to, of the accounts authorized there and
//!   bound to no other address: the one whose gamertag is the name in the packet; else the one signed in last; else
//!   nobody (status 4). Several accounts at one IP is common behind carrier-grade NAT.
//!
//! A binding lasts while packets come from its address ([`BINDING_TIMEOUT`]), one address per account. With
//! `require_ticket` (the default) only bound addresses play; names in packets are replaced by gamertags. Rooms carry
//! their creator's version: only players of that version see and join them.
//!
//! **Relay only** (unless `direct`): PEER_LIST carries zeros for every address, so players never learn each other's.
//! Each member may have the server send at most [`RELAY_BYTES_PER_SEC`] of relayed payload a second for it (a packet
//! to all counts once per recipient); more is dropped.
//!
//! **A match** is confirmed when two signed-in members of a room have each relayed [`CONFIRM`] packets that reached the
//! other; it ends when the room closes or has fewer than two signed-in members.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rand::Rng;
use serde_json::json;
use tracing::{debug, info, warn};

use crate::flood::{self, Bucket, Flood, Flooding, Mode};
use crate::ticket;
use crate::wire::{self, Listed, Peer, Request};

/// The version group of the game's own v1 clients (signed in by address, or unsigned with `--open`).
pub const V1: &str = "v1";
pub const CODE_CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
pub const PEER_TIMEOUT: Duration = Duration::from_secs(20);
pub const BINDING_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_ROOMS_PER_IP: usize = 3;
pub const MAX_ROOMS: usize = 64;
/// Relayed packets each way that confirm a match.
pub const CONFIRM: u32 = 20;
/// Relayed payload the server sends for one member, a second at most (and saved up at most).
pub const RELAY_BYTES_PER_SEC: f64 = 96.0 * 1024.0;
/// STATS_REQ from one address: one every half second.
const STATS_EVERY: Duration = Duration::from_millis(500);

#[derive(Clone, Debug)]
pub struct Options {
    /// What lobby tickets are signed with.
    pub secret: Vec<u8>,
    /// Only bound addresses play (default); off with `--open`.
    pub require_ticket: bool,
    /// PEER_LIST shows real addresses (`--direct`); otherwise zeros.
    pub direct: bool,
    /// The lowest version an AUTH may name (`--min-version`).
    pub min_version: Option<String>,
    pub flood: Mode,
    /// Rooms open at once, at most (`--max-rooms`).
    pub max_rooms: usize,
    pub relay_bytes_per_sec: f64,
}

impl Options {
    pub fn new(secret: Vec<u8>) -> Self {
        Options {
            secret,
            require_ticket: true,
            direct: false,
            min_version: None,
            flood: Mode::Watch,
            max_rooms: MAX_ROOMS,
            relay_bytes_per_sec: RELAY_BYTES_PER_SEC,
        }
    }
}

/// What the records keep (`records.rs`), in the order it happened. Times are unix seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// An account signed in (its gamertag now).
    Account {
        uid: String,
        name: String,
        at: u64,
    },
    RoomOpened {
        id: u64,
        at: u64,
        host: Option<String>,
        version: String,
        private: bool,
        max_players: u8,
    },
    RoomPeak {
        id: u64,
        peak: u8,
    },
    RoomClosed {
        id: u64,
        at: u64,
    },
    Joined {
        room: u64,
        uid: String,
        slot: u8,
        at: u64,
    },
    Left {
        room: u64,
        uid: String,
        at: u64,
    },
    MatchStarted {
        id: u64,
        room: u64,
        at: u64,
        players: Vec<String>,
    },
    MatchJoined {
        id: u64,
        uid: String,
    },
    MatchEnded {
        id: u64,
        at: u64,
    },
}

/// Counted since the first start: from the records, then here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub first_started_at: u64,
    pub rooms_created: u64,
    pub player_sessions: u64,
    pub guest_joins: u64,
    pub matches: u64,
    pub relay_packets: u64,
    pub peak_rooms: u64,
    pub peak_players: u64,
    pub last_activity_at: u64,
}

/// Where the records leave off: the next ids, and the totals.
#[derive(Clone, Debug, Default)]
pub struct Start {
    pub next_room: u64,
    pub next_match: u64,
    pub totals: Totals,
}

/// Who makes a call of the server, for flooding.
#[derive(Debug, Clone, Copy)]
pub enum Caller<'a> {
    /// A signed-in player.
    Player { account: &'a str, name: &'a str, from: IpAddr },
    /// An address before sign-in, over TCP (it cannot be made up).
    Address(IpAddr),
    /// An address nobody is signed in at, over UDP (it can be made up: refused, never timed out).
    Datagram(IpAddr),
}

/// What is counted now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Addresses bound or in a room.
    pub players: usize,
    pub rooms: usize,
    /// Members of rooms with a confirmed match.
    pub playing: usize,
}

/// A room as the portal sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub state: &'static str,
    pub capacity: u8,
    pub players: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    pub online: usize,
    pub lobbies: Vec<Shown>,
    /// Signed-in players in no room, by gamertag.
    pub idle: Vec<String>,
}

struct Member {
    addr: SocketAddr,
    name: String,
    uid: Option<String>,
    last_seen: Instant,
    lan_ip: u32,
    lan_port: u16,
    /// Relayed payload the server may still send for it.
    budget: Bucket,
    /// Over its budget now (logged once an episode).
    over: bool,
}

impl Member {
    fn new(addr: SocketAddr, name: String, uid: Option<String>, now: Instant, rate: f64) -> Self {
        Member { addr, name, uid, last_seen: now, lan_ip: 0, lan_port: 0, budget: Bucket::new(rate, rate, now), over: false }
    }
}

struct Game {
    id: u64,
    players: HashSet<String>,
}

/// Relayed bytes a room's members were sent: in all, and the busiest second.
struct Traffic {
    since: Instant,
    bytes: u64,
    second: Instant,
    in_second: u64,
    peak: u64,
    /// The last relayed packet.
    last: Instant,
}

impl Traffic {
    fn new(now: Instant) -> Self {
        Traffic { since: now, bytes: 0, second: now, in_second: 0, peak: 0, last: now }
    }
    fn add(&mut self, n: u64, now: Instant) {
        if now.saturating_duration_since(self.second) >= Duration::from_secs(1) {
            (self.second, self.in_second) = (now, 0);
        }
        self.bytes += n;
        self.last = now;
        self.in_second += n;
        self.peak = self.peak.max(self.in_second);
    }
    /// (average, peak) bytes a second.
    fn rates(&self, now: Instant) -> (u64, u64) {
        let secs = now.saturating_duration_since(self.since).as_secs_f64().max(1.0);
        ((self.bytes as f64 / secs) as u64, self.peak)
    }
}

struct Room {
    id: u64,
    code: String,
    host_name: String,
    private: bool,
    max_players: u8,
    members: BTreeMap<u8, Member>,
    ldn_info: Vec<u8>,
    version: String,
    peak: u8,
    /// Relayed packets delivered, by (from slot, to slot).
    relayed: HashMap<(u8, u8), u32>,
    game: Option<Game>,
    traffic: Traffic,
}

impl Room {
    fn count(&self) -> u8 {
        self.members.len() as u8
    }
    fn free_slot(&self) -> Option<u8> {
        (1..self.max_players).find(|s| !self.members.contains_key(s))
    }
    fn signed(&self) -> HashSet<&str> {
        self.members.values().filter_map(|m| m.uid.as_deref()).collect()
    }
}

struct Binding {
    uid: String,
    name: String,
    version: String,
    last_seen: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Authorization {
    uid: String,
    name: String,
    until: u64,
    /// Signed in after those with a lower one.
    order: u64,
}

pub struct Lobby {
    o: Options,
    rooms: HashMap<String, Room>,
    /// Address -> (room code, slot).
    at: HashMap<SocketAddr, (String, u8)>,
    bound: HashMap<SocketAddr, Binding>,
    by_uid: HashMap<String, SocketAddr>,
    authorized: HashMap<IpAddr, Vec<Authorization>>,
    signed_in: u64,
    barred: HashMap<String, u64>,
    flood: Flood,
    stats_asked: HashMap<IpAddr, Instant>,
    salt: RandomState,
    unique: HashSet<u64>,
    totals: Totals,
    next_room: u64,
    next_match: u64,
    boot: Instant,
    out: Vec<(SocketAddr, Vec<u8>)>,
    records: Vec<Record>,
}

/// Whether `version` is `min` or later, compared as dotted numbers ("0.10.0" after "0.9.1").
pub fn at_least(version: &str, min: &str) -> bool {
    let parts = |v: &str| -> Option<Vec<u64>> { v.split('.').map(|p| p.parse().ok()).collect() };
    let (Some(mut v), Some(mut m)) = (parts(version), parts(min)) else { return false };
    let n = v.len().max(m.len());
    v.resize(n, 0);
    m.resize(n, 0);
    v >= m
}

fn same_name(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

impl Lobby {
    pub fn new(o: Options, start: Start, now: Instant) -> Self {
        Lobby {
            o,
            rooms: HashMap::new(),
            at: HashMap::new(),
            bound: HashMap::new(),
            by_uid: HashMap::new(),
            authorized: HashMap::new(),
            signed_in: 0,
            barred: HashMap::new(),
            flood: Flood::default(),
            stats_asked: HashMap::new(),
            salt: RandomState::new(),
            unique: HashSet::new(),
            totals: start.totals,
            next_room: start.next_room.max(1),
            next_match: start.next_match.max(1),
            boot: now,
            out: Vec::new(),
            records: Vec::new(),
        }
    }

    pub fn take_out(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut self.out)
    }

    pub fn take_records(&mut self) -> Vec<Record> {
        std::mem::take(&mut self.records)
    }

    fn send(&mut self, to: SocketAddr, p: Vec<u8>) {
        self.out.push((to, p));
    }

    // ---- sign-in -------------------------------------------------------------------------------

    /// `POST /signin/v1/ticket` gave `uid` a ticket from `ip`, until `until`: a v1 game at `ip` may play as it. It
    /// replaces the account's earlier authorization; if the account plays from another IP, that address leaves.
    pub fn authorize(&mut self, ip: IpAddr, uid: &str, name: &str, until: u64, unix: u64) {
        for list in self.authorized.values_mut() {
            list.retain(|a| a.uid != uid);
        }
        self.authorized.retain(|_, l| !l.is_empty());
        self.signed_in += 1;
        let a = Authorization { uid: uid.into(), name: name.into(), until, order: self.signed_in };
        self.authorized.entry(ip).or_default().push(a);
        if let Some(addr) = self.by_uid.get(uid).copied() {
            if addr.ip() != ip {
                info!("signed in from another address: the old one leaves");
                self.drop_address(addr, unix);
            } else {
                self.rename(addr, name);
            }
        }
    }

    /// The live authorizations at `ip`.
    fn authorizations(&self, ip: IpAddr, unix: u64) -> Vec<Authorization> {
        self.authorized.get(&ip).map_or(vec![], |l| l.iter().filter(|a| a.until > unix).cloned().collect())
    }

    /// Whether an unbound address at this IP may look at the rooms.
    fn may_look(&self, from: SocketAddr, unix: u64) -> bool {
        !self.o.require_ticket || !self.authorizations(from.ip(), unix).is_empty()
    }

    /// The account to bind an unbound v1 address to, from its IP's authorizations: or ROOM_JOINED's status.
    fn by_address(&self, from: SocketAddr, named: &str, now: Instant, unix: u64) -> Result<Authorization, u8> {
        let live = self.authorizations(from.ip(), unix);
        if live.len() > 1 {
            info!(accounts = live.len(), "shared address: {} accounts", live.len());
        }
        // (never an account bound to another address, nor one that may not play)
        let free: Vec<&Authorization> =
            live.iter().filter(|a| !self.by_uid.contains_key(&a.uid) && !self.is_barred(&a.uid, unix)).collect();
        fn latest(all: Vec<&Authorization>) -> Option<&Authorization> {
            all.into_iter().max_by_key(|a| a.order)
        }
        let named_so: Vec<&Authorization> = free.iter().copied().filter(|a| same_name(&a.name, named)).collect();
        let Some(a) = latest(named_so).or_else(|| latest(free)) else { return Err(wire::SIGN_IN) };
        if self.o.flood == Mode::Enforce && self.flood.timed_out(&format!("account {}", a.uid), now).is_some() {
            return Err(wire::FLOODING);
        }
        Ok(a.clone())
    }

    fn is_barred(&self, uid: &str, unix: u64) -> bool {
        self.barred.get(uid).is_some_and(|until| *until > unix)
    }

    /// Binds `addr` to an account: one address per account, one account per address.
    fn bind(&mut self, addr: SocketAddr, uid: &str, name: &str, version: &str, now: Instant, unix: u64) {
        if let Some(old) = self.by_uid.get(uid).copied().filter(|old| *old != addr) {
            info!("signed in at another address: the old one leaves");
            self.drop_address(old, unix);
        }
        match self.bound.get(&addr) {
            Some(b) if b.uid != uid || b.version != version => self.drop_address(addr, unix),
            _ => {}
        }
        self.bound.insert(addr, Binding { uid: uid.into(), name: name.into(), version: version.into(), last_seen: now });
        self.by_uid.insert(uid.into(), addr);
        self.rename(addr, name);
        self.records.push(Record::Account { uid: uid.into(), name: name.into(), at: unix });
    }

    /// The gamertag of a bound address changed: in its binding and its room.
    fn rename(&mut self, addr: SocketAddr, name: &str) {
        if let Some(b) = self.bound.get_mut(&addr) {
            b.name = name.into();
        }
        if let Some((code, slot)) = self.at.get(&addr) {
            if let Some(room) = self.rooms.get_mut(code) {
                if let Some(m) = room.members.get_mut(slot) {
                    m.name = name.into();
                }
                if *slot == 0 {
                    room.host_name = name.into();
                }
            }
        }
    }

    fn unbind(&mut self, addr: SocketAddr) {
        if let Some(b) = self.bound.remove(&addr) {
            if self.by_uid.get(&b.uid) == Some(&addr) {
                self.by_uid.remove(&b.uid);
            }
        }
    }

    /// Out of its room (as LEAVE), and unbound.
    fn drop_address(&mut self, addr: SocketAddr, unix: u64) {
        self.remove_addr(addr, unix);
        self.unbind(addr);
    }

    /// The accounts signed in here (bound, or authorized): the seat check asks about them.
    pub fn accounts(&self) -> Vec<String> {
        let mut all: Vec<String> = self.by_uid.keys().cloned().collect();
        all.extend(self.authorized.values().flatten().map(|a| a.uid.clone()));
        all.sort();
        all.dedup();
        all
    }

    /// `uid` may not play until `until` (unix seconds; past every ticket it may hold): out now if it is in. Whether
    /// it was.
    pub fn bar(&mut self, uid: &str, until: u64, unix: u64) -> bool {
        self.barred.insert(uid.into(), until);
        for list in self.authorized.values_mut() {
            list.retain(|a| a.uid != uid);
        }
        self.authorized.retain(|_, l| !l.is_empty());
        match self.by_uid.get(uid).copied() {
            Some(addr) => {
                self.drop_address(addr, unix);
                true
            }
            None => false,
        }
    }

    /// `uid` may play again (the Identity Provider gave it a token). A timeout for flooding stays.
    pub fn unbar(&mut self, uid: &str) {
        self.barred.remove(uid);
    }

    // ---- flooding ------------------------------------------------------------------------------

    /// One call of the server by `who` ([`flood`]). Err: refused, with why. Calls from this machine are not counted.
    pub fn call(&mut self, who: Caller<'_>, method: &'static str, now: Instant, unix: u64) -> Result<(), String> {
        let flooded = |left: Duration| format!("too many calls to the server: try again in {}", flood::shown(left));
        let (key, account, name, from, spoofable) = match who {
            _ if self.o.flood == Mode::Off => return Ok(()),
            Caller::Player { account, name, from } => (format!("account {account}"), Some(account), name, from, false),
            Caller::Address(ip) | Caller::Datagram(ip) if ip.is_loopback() => return Ok(()),
            Caller::Address(ip) => (format!("ip {ip}"), None, "-", ip, false),
            Caller::Datagram(ip) => (format!("ip {ip}"), None, "-", ip, true),
        };
        let enforce = self.o.flood == Mode::Enforce;
        if let Some(left) = self.flood.timed_out(&key, now).filter(|_| enforce) {
            return Err(flooded(left));
        }
        let player = account.unwrap_or("-");
        let shown = |e: &flood::Episode| (format!("{:.0}", e.secs), format!("{:.1}", e.per_sec()));
        match self.flood.call(&key, method, now) {
            Flooding::No => Ok(()),
            Flooding::Over if enforce => Err("too many calls to the server: slow down".into()),
            Flooding::Over => Ok(()),
            Flooding::Sustained(e) if !enforce => {
                let ((secs, per_sec), top) = (shown(&e), e.shown_top());
                warn!(player, gamertag = name, address = %from, secs, calls = e.calls, per_sec, top, "flooding (watch only): would kick");
                Ok(())
            }
            Flooding::Sustained(e) if spoofable => {
                let ((secs, per_sec), top) = (shown(&e), e.shown_top());
                warn!(address = %from, secs, calls = e.calls, per_sec, top, "flooding: refused (an address: never timed out)");
                Err("too many calls to the server: slow down".into())
            }
            Flooding::Sustained(e) => {
                let (strike, timeout) = self.flood.kick(&key, now);
                let ((secs, per_sec), top, mins) = (shown(&e), e.shown_top(), timeout.as_secs() / 60);
                warn!(player, gamertag = name, address = %from, strike, timeout_mins = mins, secs, calls = e.calls, per_sec, top, "flooding: kicked");
                if let Some(account) = account {
                    if let Some(addr) = self.by_uid.get(account).copied() {
                        self.drop_address(addr, unix);
                    }
                }
                Err(flooded(timeout))
            }
            Flooding::Ended(e) => {
                let ((secs, per_sec), top) = (shown(&e), e.shown_top());
                info!(player, gamertag = name, address = %from, secs, calls = e.calls, per_sec, top, "flooding ended");
                Ok(())
            }
        }
    }

    /// A lobby request from `from`, counted: by its account if it is bound, else by its address.
    fn counted(&mut self, from: SocketAddr, method: &'static str, now: Instant, unix: u64) -> bool {
        let result = match self.bound.get(&from) {
            Some(b) => {
                let (uid, name) = (b.uid.clone(), b.name.clone());
                self.call(Caller::Player { account: &uid, name: &name, from: from.ip() }, method, now, unix)
            }
            None => self.call(Caller::Datagram(from.ip()), method, now, unix),
        };
        result.is_ok()
    }

    // ---- datagrams -----------------------------------------------------------------------------

    /// A datagram from `from`. `now`: monotonic; `unix`: seconds.
    pub fn received(&mut self, data: &[u8], from: SocketAddr, now: Instant, unix: u64) {
        let Some((h, r)) = wire::parse(data) else { return };
        if let Some(b) = self.bound.get_mut(&from) {
            b.last_seen = now;
        }
        let method = match &r {
            Request::Relay { kind, dst, rest } => return self.relay(from, h.seq, *kind, *dst, rest, now, unix),
            Request::Create { .. } => "create",
            Request::Join { .. } => "join",
            Request::Leave => "leave",
            Request::List => "list",
            Request::Keepalive => "keepalive",
            Request::SetLdnInfo(_) => "ldninfo",
            Request::ScanPublic => "scan",
            Request::PeerLan { .. } => "peerlan",
            Request::Stats => "stats",
            Request::Auth(_) => "auth",
        };
        if !self.counted(from, method, now, unix) {
            match r {
                Request::Create { .. } | Request::Join { .. } => {
                    self.send(from, wire::room_joined(h.seq, wire::FLOODING, 0, "", 0, 0))
                }
                Request::Auth(_) => self.send(from, wire::auth_resp(h.seq, wire::AUTH_FLOODING, "", 0)),
                _ => {}
            }
            return;
        }
        match r {
            Request::Create { max_players, name, private } => {
                self.create(from, h.seq, max_players, &name, private, now, unix)
            }
            Request::Join { code, name } => self.join(from, h.seq, &code, &name, now, unix),
            Request::Leave => self.remove_addr(from, unix),
            Request::List => self.list(from, h.seq, unix),
            Request::Keepalive => self.keepalive(from, h.seq, now),
            Request::SetLdnInfo(info) => self.set_ldn_info(from, info, now),
            Request::ScanPublic => self.scan(from, h.seq, unix),
            Request::PeerLan { ip, port } => self.peer_lan(from, ip, port, now),
            Request::Stats => self.stats(from, h.seq, now, unix),
            Request::Auth(fields) => self.auth(from, h.seq, fields, now, unix),
            Request::Relay { .. } => unreachable!("relayed above"),
        }
    }

    fn auth(&mut self, from: SocketAddr, seq: u16, fields: Option<(&[u8], &[u8])>, now: Instant, unix: u64) {
        let answer = |status| wire::auth_resp(seq, status, "", 0);
        let Some((t, version)) = fields else { return self.send(from, answer(wire::AUTH_INVALID)) };
        let player = match ticket::check(&self.o.secret, Some(t), unix) {
            Ok(p) => p,
            Err(why) => {
                debug!(why, "AUTH refused");
                return self.send(from, answer(wire::AUTH_INVALID));
            }
        };
        if self.is_barred(&player.account, unix) {
            return self.send(from, answer(wire::AUTH_BARRED));
        }
        let who = Caller::Player { account: &player.account, name: &player.name, from: from.ip() };
        if !self.bound.get(&from).is_some_and(|b| b.uid == player.account) && self.call(who, "auth", now, unix).is_err() {
            return self.send(from, answer(wire::AUTH_FLOODING));
        }
        let version = String::from_utf8_lossy(version).into_owned();
        if self.o.min_version.as_deref().is_some_and(|min| !at_least(&version, min)) {
            return self.send(from, answer(wire::AUTH_VERSION));
        }
        self.bind(from, &player.account, &player.name, &version, now, unix);
        let secs = u32::try_from(player.expires.saturating_sub(unix)).unwrap_or(u32::MAX);
        self.send(from, wire::auth_resp(seq, wire::AUTH_OK, &player.name, secs));
    }

    /// Who a CREATE or JOIN comes from: its name, account and version; or ROOM_JOINED's status.
    fn player(
        &mut self,
        from: SocketAddr,
        named: &str,
        now: Instant,
        unix: u64,
    ) -> Result<(String, Option<String>, String), u8> {
        if !self.bound.contains_key(&from) {
            match self.by_address(from, named, now, unix) {
                Ok(a) => {
                    debug!("signed in by address");
                    self.bind(from, &a.uid, &a.name, V1, now, unix);
                }
                Err(status) if self.o.require_ticket => return Err(status),
                Err(_) => return Ok((named.to_string(), None, V1.into())), // (--open: as v1)
            }
        }
        let b = &self.bound[&from];
        Ok((b.name.clone(), Some(b.uid.clone()), b.version.clone()))
    }

    #[allow(clippy::too_many_arguments)]
    fn create(&mut self, from: SocketAddr, seq: u16, max: u8, named: &str, private: bool, now: Instant, unix: u64) {
        let (name, uid, version) = match self.player(from, named, now, unix) {
            Ok(p) => p,
            Err(status) => return self.send(from, wire::room_joined(seq, status, 0, "", 0, 0)),
        };
        let name = if name.is_empty() { "Host".to_string() } else { name };
        self.remove_addr(from, unix);
        let ip = from.ip();
        let ip_rooms = self.rooms.values().filter(|r| r.members.get(&0).is_some_and(|m| m.addr.ip() == ip)).count();
        let account_rooms = uid.as_ref().map_or(0, |u| {
            self.rooms.values().filter(|r| r.members.get(&0).is_some_and(|m| m.uid.as_ref() == Some(u))).count()
        });
        if ip_rooms >= MAX_ROOMS_PER_IP || account_rooms >= 1 || self.rooms.len() >= self.o.max_rooms {
            info!(ip_rooms, total = self.rooms.len(), "room creation refused");
            return self.send(from, wire::room_joined(seq, wire::TOO_MANY, 0, "", 0, 0));
        }
        let code = self.new_code();
        let id = self.next_room;
        self.next_room += 1;
        let max_players = max.clamp(2, 4);
        let mut room = Room {
            id,
            code: code.clone(),
            host_name: name.clone(),
            private,
            max_players,
            members: BTreeMap::new(),
            ldn_info: Vec::new(),
            version: version.clone(),
            peak: 1,
            relayed: HashMap::new(),
            game: None,
            traffic: Traffic::new(now),
        };
        room.members.insert(0, Member::new(from, name.clone(), uid.clone(), now, self.o.relay_bytes_per_sec));
        self.rooms.insert(code.clone(), room);
        self.at.insert(from, (code.clone(), 0));
        self.records.push(Record::RoomOpened { id, at: unix, host: uid.clone(), version, private, max_players });
        if let Some(uid) = uid {
            self.records.push(Record::Joined { room: id, uid, slot: 0, at: unix });
        }
        self.activity(ip, true, unix);
        let kind = if private { "private" } else { "public" };
        info!(room = id, host = name, kind, max = max_players, "room created");
        self.send(from, wire::room_joined(seq, wire::JOINED, 0, &code, 1, max_players));
    }

    fn join(&mut self, from: SocketAddr, seq: u16, code: &str, named: &str, now: Instant, unix: u64) {
        let Some(room) = self.rooms.get(code) else {
            return self.send(from, wire::room_joined(seq, wire::NO_ROOM, 0, code, 0, 0));
        };
        let room_version = room.version.clone();
        let (name, uid, version) = match self.player(from, named, now, unix) {
            Ok(p) => p,
            Err(status) => return self.send(from, wire::room_joined(seq, status, 0, code, 0, 0)),
        };
        let name = if name.is_empty() { "Player".to_string() } else { name };
        if version != room_version {
            return self.send(from, wire::room_joined(seq, wire::OTHER_VERSION, 0, code, 0, 0));
        }
        if let Some((c, slot)) = self.at.get(&from).cloned().filter(|(c, _)| c == code) {
            let room = self.rooms.get_mut(&c).expect("its room");
            let m = room.members.get_mut(&slot).expect("its member");
            (m.last_seen, m.name) = (now, name);
            let (count, max) = (room.count(), room.max_players);
            return self.send(from, wire::room_joined(seq, wire::JOINED, slot, code, count, max));
        }
        self.remove_addr(from, unix);
        let rate = self.o.relay_bytes_per_sec;
        let Some(room) = self.rooms.get_mut(code) else {
            return self.send(from, wire::room_joined(seq, wire::NO_ROOM, 0, code, 0, 0));
            // (it was the host's own)
        };
        let Some(slot) = room.free_slot() else {
            let (count, max) = (room.count(), room.max_players);
            return self.send(from, wire::room_joined(seq, wire::FULL, 0, code, count, max));
        };
        room.members.insert(slot, Member::new(from, name.clone(), uid.clone(), now, rate));
        let (id, count, max) = (room.id, room.count(), room.max_players);
        if count > room.peak {
            room.peak = count;
            self.records.push(Record::RoomPeak { id, peak: count });
        }
        if let Some(uid) = &uid {
            self.records.push(Record::Joined { room: id, uid: uid.clone(), slot, at: unix });
            if let Some(game) = room.game.as_mut().filter(|g| !g.players.contains(uid)) {
                game.players.insert(uid.clone());
                self.records.push(Record::MatchJoined { id: game.id, uid: uid.clone() });
            }
        }
        self.at.insert(from, (code.to_string(), slot));
        self.activity(from.ip(), false, unix);
        info!(room = id, player = name, slot, count, max, "joined");
        self.send(from, wire::room_joined(seq, wire::JOINED, slot, code, count, max));
        self.peer_list(code, None);
    }

    /// The version of rooms an address may see; `None`: none.
    fn looks_for(&self, from: SocketAddr, unix: u64) -> Option<String> {
        match self.bound.get(&from) {
            Some(b) => Some(b.version.clone()),
            None => self.may_look(from, unix).then(|| V1.to_string()),
        }
    }

    fn listed(&self, version: &str) -> Vec<&Room> {
        let mut rooms: Vec<&Room> = self.rooms.values().filter(|r| !r.private && r.version == version).collect();
        rooms.sort_by_key(|r| r.id);
        rooms
    }

    fn list(&mut self, from: SocketAddr, seq: u16, unix: u64) {
        let Some(version) = self.looks_for(from, unix) else {
            return self.send(from, wire::room_list(seq, &[]));
        };
        let p = {
            let rooms = self.listed(&version);
            let shown: Vec<Listed<'_>> = rooms
                .iter()
                .take(wire::MAX_LISTED)
                .map(|r| Listed { code: &r.code, host: &r.host_name, count: r.count(), max: r.max_players })
                .collect();
            wire::room_list(seq, &shown)
        };
        self.send(from, p);
    }

    fn scan(&mut self, from: SocketAddr, seq: u16, unix: u64) {
        let Some(version) = self.looks_for(from, unix) else { return };
        let answers: Vec<Vec<u8>> = self
            .listed(&version)
            .iter()
            .filter(|r| r.ldn_info.len() == wire::LDN_INFO)
            .take(wire::MAX_LISTED)
            .map(|r| wire::scan_resp(seq, &r.code, &r.ldn_info))
            .collect();
        for p in answers {
            self.send(from, p);
        }
    }

    fn set_ldn_info(&mut self, from: SocketAddr, info: &[u8], now: Instant) {
        let Some((code, 0)) = self.at.get(&from).cloned() else { return };
        if let Some(room) = self.rooms.get_mut(&code) {
            if let Some(m) = room.members.get_mut(&0) {
                m.last_seen = now;
            }
            room.ldn_info = info.to_vec();
        }
    }

    fn peer_lan(&mut self, from: SocketAddr, ip: u32, port: u16, now: Instant) {
        let Some((code, slot)) = self.at.get(&from).cloned() else { return };
        let Some(m) = self.rooms.get_mut(&code).and_then(|r| r.members.get_mut(&slot)) else { return };
        (m.last_seen, m.lan_ip, m.lan_port) = (now, ip, port);
        self.peer_list(&code, None);
    }

    fn keepalive(&mut self, from: SocketAddr, seq: u16, now: Instant) {
        let Some((code, slot)) = self.at.get(&from).cloned().filter(|(c, _)| self.rooms.contains_key(c)) else {
            return self.send(from, wire::keepalive_ack(seq, false, 0, 0));
        };
        let room = self.rooms.get_mut(&code).expect("just checked");
        if let Some(m) = room.members.get_mut(&slot) {
            m.last_seen = now;
        }
        let (count, max) = (room.count(), room.max_players);
        self.send(from, wire::keepalive_ack(seq, true, count, max));
        if count > 1 {
            self.peer_list(&code, Some(from));
        }
    }

    fn stats(&mut self, from: SocketAddr, seq: u16, now: Instant, unix: u64) {
        let ip = from.ip();
        if self.stats_asked.get(&ip).is_some_and(|at| now.saturating_duration_since(*at) < STATS_EVERY) {
            return;
        }
        self.stats_asked.insert(ip, now);
        if self.stats_asked.len() > 1024 {
            self.stats_asked.retain(|_, at| now.saturating_duration_since(*at) < Duration::from_secs(60));
        }
        let json = self.stats_json(now, unix).to_string();
        self.send(from, wire::stats_resp(seq, &json));
    }

    /// STATS_RESP's JSON, as v1 has it.
    pub fn stats_json(&self, now: Instant, unix: u64) -> serde_json::Value {
        let public = self.rooms.values().filter(|r| !r.private).count();
        let players: usize = self.rooms.values().map(|r| r.members.len()).sum();
        let t = &self.totals;
        let last = t.last_activity_at;
        json!({
            "v": 1,
            "uptime_sec": now.saturating_duration_since(self.boot).as_secs(),
            "first_started_at": t.first_started_at,
            "active_rooms_public": public,
            "active_rooms_private": self.rooms.len() - public,
            "active_rooms_total": self.rooms.len(),
            "active_players": players,
            "peak_rooms": t.peak_rooms,
            "peak_players": t.peak_players,
            "total_rooms_created": t.rooms_created,
            "total_player_sessions": t.player_sessions,
            "total_guest_joins": t.guest_joins,
            "unique_players_since_boot": self.unique.len(),
            "relay_packets": t.relay_packets,
            "last_activity_at": last,
            "last_activity_sec_ago": (last > 0).then(|| unix.saturating_sub(last)),
        })
    }

    fn activity(&mut self, ip: IpAddr, created: bool, unix: u64) {
        self.unique.insert(self.salt.hash_one(ip));
        let t = &mut self.totals;
        if created {
            t.rooms_created += 1;
        } else {
            t.guest_joins += 1;
        }
        t.player_sessions += 1;
        t.peak_rooms = t.peak_rooms.max(self.rooms.len() as u64);
        t.peak_players = t.peak_players.max(self.rooms.values().map(|r| r.members.len() as u64).sum());
        t.last_activity_at = unix;
    }

    #[allow(clippy::too_many_arguments)]
    fn relay(&mut self, from: SocketAddr, seq: u16, kind: u8, dst: u8, rest: &[u8], now: Instant, unix: u64) {
        if self.o.require_ticket && !self.bound.contains_key(&from) {
            return;
        }
        let Some((code, src)) = self.at.get(&from).cloned() else { return };
        let Some(room) = self.rooms.get_mut(&code) else { return };
        let to: Vec<(u8, SocketAddr)> = room
            .members
            .iter()
            .filter(|(s, _)| if dst == wire::ALL { **s != src } else { **s == dst })
            .map(|(s, m)| (*s, m.addr))
            .collect();
        let bytes = (rest.len() * to.len()) as f64;
        let room_id = room.id;
        let Some(m) = room.members.get_mut(&src) else { return };
        m.last_seen = now;
        if !m.budget.take(now, bytes) {
            if !m.over {
                m.over = true;
                warn!(room = room_id, slot = src, "relay over its budget (96 KiB/s): dropping");
            }
            return;
        }
        if m.over {
            m.over = false;
            info!(room = room_id, slot = src, "relay back within its budget");
        }
        let p = wire::relay(kind, seq, dst, src, rest);
        for (slot, addr) in &to {
            self.out.push((*addr, p.clone()));
            if *slot != src {
                *room.relayed.entry((src, *slot)).or_default() += 1;
            }
        }
        room.traffic.add(bytes as u64, now);
        self.totals.relay_packets += to.len() as u64;
        if room.game.is_none() {
            let to: Vec<u8> = to.iter().map(|(s, _)| *s).collect();
            self.confirm(&code, src, &to, now, unix);
        }
    }

    /// Whether relayed traffic between `src` and any of `to` now confirms a match in room `code`.
    fn confirm(&mut self, code: &str, src: u8, to: &[u8], now: Instant, unix: u64) {
        let Some(room) = self.rooms.get_mut(code) else { return };
        let count = |a: u8, b: u8| room.relayed.get(&(a, b)).copied().unwrap_or(0);
        let uid = |s: u8| room.members.get(&s).and_then(|m| m.uid.clone());
        let found = to.iter().any(|dst| {
            *dst != src
                && count(src, *dst) >= CONFIRM
                && count(*dst, src) >= CONFIRM
                && matches!((uid(src), uid(*dst)), (Some(a), Some(b)) if a != b)
        });
        if !found || room.signed().len() < 2 {
            return;
        }
        let id = self.next_match;
        self.next_match += 1;
        let players: HashSet<String> = room.signed().into_iter().map(str::to_string).collect();
        let names: Vec<&str> = room.members.values().filter(|m| m.uid.is_some()).map(|m| m.name.as_str()).collect();
        let (avg, peak) = room.traffic.rates(now);
        info!(
            room = room.id,
            r#match = id,
            players = names.join(", "),
            avg_bytes_per_sec = avg,
            peak_bytes_per_sec = peak,
            "match confirmed"
        );
        let mut uids: Vec<String> = players.iter().cloned().collect();
        uids.sort();
        self.records.push(Record::MatchStarted { id, room: room.id, at: unix, players: uids });
        room.game = Some(Game { id, players });
        self.totals.matches += 1;
    }

    /// Out of its room: v1's `remove_addr`. The host leaving closes the room.
    fn remove_addr(&mut self, addr: SocketAddr, unix: u64) {
        let Some((code, slot)) = self.at.remove(&addr) else { return };
        let Some(room) = self.rooms.get_mut(&code) else { return };
        let member = room.members.remove(&slot);
        if let Some(uid) = member.as_ref().and_then(|m| m.uid.clone()) {
            self.records.push(Record::Left { room: room.id, uid, at: unix });
        }
        if slot == 0 {
            self.close(&code, unix, "host left");
        } else if let Some(m) = member {
            room.relayed.retain(|(a, b), _| *a != slot && *b != slot);
            let (id, count, max) = (room.id, room.count(), room.max_players);
            if room.signed().len() < 2 {
                if let Some(game) = room.game.take() {
                    self.records.push(Record::MatchEnded { id: game.id, at: unix });
                    info!(room = id, r#match = game.id, "match ended");
                }
            }
            info!(room = id, player = m.name, slot, count, max, "left");
            self.peer_list(&code, None);
        }
    }

    /// Closes a room: its other members are let go (v1 tells them nothing; their KEEPALIVE says it).
    fn close(&mut self, code: &str, unix: u64, why: &str) {
        let Some(room) = self.rooms.remove(code) else { return };
        for m in room.members.values() {
            self.at.remove(&m.addr);
            if let Some(uid) = &m.uid {
                self.records.push(Record::Left { room: room.id, uid: uid.clone(), at: unix });
            }
        }
        if let Some(game) = room.game {
            self.records.push(Record::MatchEnded { id: game.id, at: unix });
            info!(room = room.id, r#match = game.id, "match ended");
        }
        self.records.push(Record::RoomClosed { id: room.id, at: unix });
        let (avg, peak) = room.traffic.rates(room.traffic.last);
        let relayed = room.traffic.bytes;
        info!(
            room = room.id,
            why,
            relayed_bytes = relayed,
            avg_bytes_per_sec = avg,
            peak_bytes_per_sec = peak,
            "room closed"
        );
    }

    fn peer_list(&mut self, code: &str, only: Option<SocketAddr>) {
        let Some(room) = self.rooms.get(code) else { return };
        let peers: Vec<Peer> = room
            .members
            .iter()
            .map(|(slot, m)| {
                if !self.o.direct {
                    return Peer { slot: *slot, ..Peer::default() };
                }
                let ip = match m.addr.ip() {
                    IpAddr::V4(v4) => v4.octets(),
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or([0; 4], |v4| v4.octets()),
                };
                Peer { slot: *slot, ip, port: m.addr.port(), lan_ip: m.lan_ip, lan_port: m.lan_port }
            })
            .collect();
        let p = wire::peer_list(&peers);
        let to: Vec<SocketAddr> = match only {
            Some(a) => vec![a],
            None => room.members.values().map(|m| m.addr).collect(),
        };
        for a in to {
            self.out.push((a, p.clone()));
        }
    }

    fn new_code(&self) -> String {
        let mut rng = rand::thread_rng();
        let mut make = || (0..6).map(|_| CODE_CHARS[rng.gen_range(0..CODE_CHARS.len())] as char).collect::<String>();
        for _ in 0..100 {
            let code = make();
            if !self.rooms.contains_key(&code) {
                return code;
            }
        }
        make()
    }

    // ---- time ----------------------------------------------------------------------------------

    /// What has timed out by now: members (20 s), bindings (60 s), authorizations, bars, flooding.
    pub fn sweep(&mut self, now: Instant, unix: u64) {
        let stale: Vec<SocketAddr> = self
            .rooms
            .values()
            .flat_map(|r| r.members.values())
            .filter(|m| now.saturating_duration_since(m.last_seen) > PEER_TIMEOUT)
            .map(|m| m.addr)
            .collect();
        for addr in stale {
            self.remove_addr(addr, unix);
        }
        let empty: Vec<String> =
            self.rooms.iter().filter(|(_, r)| !r.members.contains_key(&0)).map(|(c, _)| c.clone()).collect();
        for code in empty {
            self.close(&code, unix, "empty");
        }
        let idle: Vec<SocketAddr> = self
            .bound
            .iter()
            .filter(|(_, b)| now.saturating_duration_since(b.last_seen) > BINDING_TIMEOUT)
            .map(|(a, _)| *a)
            .collect();
        for addr in idle {
            self.drop_address(addr, unix);
        }
        for list in self.authorized.values_mut() {
            list.retain(|a| a.until > unix);
        }
        self.authorized.retain(|_, l| !l.is_empty());
        self.barred.retain(|_, until| *until > unix);
        self.flood.sweep(now);
    }

    /// Every room closed, at shutdown.
    pub fn close_all(&mut self, unix: u64) {
        let codes: Vec<String> = self.rooms.keys().cloned().collect();
        for code in codes {
            self.close(&code, unix, "server stopping");
        }
    }

    // ---- what is shown -------------------------------------------------------------------------

    pub fn status(&self) -> Status {
        let addrs: HashSet<&SocketAddr> = self.at.keys().chain(self.bound.keys()).collect();
        let playing = self.rooms.values().filter(|r| r.game.is_some()).map(|r| r.members.len()).sum();
        Status { players: addrs.len(), rooms: self.rooms.len(), playing }
    }

    pub fn totals(&self) -> &Totals {
        &self.totals
    }

    /// What the portal sees: rooms and who is in them, by gamertag; no code, account id or address.
    pub fn seen(&self) -> Seen {
        let mut rooms: Vec<&Room> = self.rooms.values().collect();
        rooms.sort_by_key(|r| r.id);
        let lobbies = rooms
            .iter()
            .map(|r| Shown {
                state: if r.game.is_some() { "playing" } else { "waiting" },
                capacity: r.max_players,
                players: r.members.values().map(|m| m.name.clone()).collect(),
            })
            .collect();
        let mut idle: Vec<String> =
            self.bound.iter().filter(|(a, _)| !self.at.contains_key(a)).map(|(_, b)| b.name.clone()).collect();
        idle.sort();
        Seen { online: self.status().players, lobbies, idle }
    }
}

#[cfg(test)]
mod tests;
