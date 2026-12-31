// SPDX-License-Identifier: AGPL-3.0-or-later
//! The lobby's tests: simulated players, no socket, the clock moved by hand.

use super::*;
use crate::wire::*;

const SECRET: &[u8] = b"a test secret, of these tests only";
const UNIX: u64 = 1_800_000_000;

struct T {
    l: Lobby,
    now: Instant,
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ticket(uid: &str, name: &str) -> Vec<u8> {
    ticket::sign(SECRET, &format!("{uid}|{name}|{}", UNIX + 600)).into_bytes()
}

impl T {
    fn new(f: impl FnOnce(&mut Options)) -> T {
        let mut o = Options::new(SECRET.to_vec());
        f(&mut o);
        let now = Instant::now();
        T { l: Lobby::new(o, Start::default(), now), now }
    }
    fn open() -> T {
        T::new(|o| o.require_ticket = false)
    }
    fn send(&mut self, from: &str, p: &[u8]) -> Vec<(SocketAddr, Vec<u8>)> {
        self.l.received(p, addr(from), self.now, UNIX);
        self.l.take_out()
    }
    /// The one answer of a kind to `from`.
    fn answer(&mut self, from: &str, p: &[u8], kind: u8) -> Vec<u8> {
        let out = self.send(from, p);
        out.into_iter().find(|(a, p)| *a == addr(from) && p[4] == kind).expect("an answer").1
    }
    fn joined(&mut self, from: &str, p: &[u8]) -> (u8, u8, String, u8, u8) {
        read_room_joined(&self.answer(from, p, ROOM_JOINED)).unwrap()
    }
    fn list(&mut self, from: &str) -> Vec<(String, String, u8, u8)> {
        read_room_list(&self.answer(from, &packet(LIST_ROOMS, 0, 1, b""), ROOM_LIST)).unwrap()
    }
    fn auth(&mut self, from: &str, uid: &str, name: &str, version: &str) -> (u8, String, u32) {
        read_auth_resp(&self.answer(from, &auth(1, &ticket(uid, name), version), AUTH_RESP)).unwrap()
    }
    fn later(&mut self, secs: u64) {
        self.now += Duration::from_secs(secs);
    }
    fn players(&self) -> Vec<String> {
        self.l.seen().lobbies[0].players.clone()
    }
}

const A: &str = "198.51.100.1:5000";
const B: &str = "198.51.100.2:5000";
const C: &str = "198.51.100.3:5000";

#[test]
fn create_join_leave_and_the_host_closes() {
    let mut t = T::open();
    let (status, slot, code, count, max) = t.joined(A, &create_room(3, 9, "Ann", false));
    assert_eq!((status, slot, count, max), (JOINED, 0, 1, 4), "max players clamped to 4");
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|c| CODE_CHARS.contains(&c)));
    assert_eq!(t.joined(B, &join_room(4, &code.to_lowercase(), "Bee")), (JOINED, 1, code.clone(), 2, 4));
    assert_eq!(t.joined(B, &join_room(4, &code, "Bee")), (JOINED, 1, code.clone(), 2, 4), "again: the same slot");
    assert_eq!(t.joined(C, &join_room(5, "ZZZZZZ", "Cy")).0, NO_ROOM);
    assert_eq!(t.list(C), vec![(code.clone(), "Ann".into(), 2, 4)]);
    t.send(B, &packet(LEAVE_ROOM, 0, 1, b""));
    assert_eq!(t.l.status().players, 1);
    assert_eq!(t.joined(B, &join_room(4, &code, "Bee")).1, 1, "back in");
    t.send(A, &packet(LEAVE_ROOM, 0, 1, b""));
    assert_eq!(t.l.status(), Status::default(), "the host left: closed");
    assert_eq!(t.answer(B, &packet(KEEPALIVE, 0, 9, b""), KEEPALIVE_ACK), keepalive_ack(9, false, 0, 0));
    let r = t.l.take_records();
    assert!(r.iter().any(|r| matches!(r, Record::RoomOpened { host: None, .. })));
    assert!(matches!(r.last(), Some(Record::RoomClosed { .. })));
}

#[test]
fn full_rooms_private_rooms_and_limits() {
    let mut t = T::new(|o| (o.require_ticket, o.max_rooms) = (false, 5));
    let code = t.joined(A, &create_room(1, 2, "Ann", true)).2;
    assert_eq!(t.joined(B, &join_room(1, &code, "Bee")).0, JOINED);
    assert_eq!(t.joined(C, &join_room(1, &code, "Cy")).0, FULL);
    assert_eq!(t.list(C), vec![], "private");
    for port in 1..=3 {
        assert_eq!(t.joined(&format!("203.0.113.9:{port}"), &create_room(1, 4, "x", false)).0, JOINED);
    }
    assert_eq!(t.joined("203.0.113.9:4", &create_room(1, 4, "x", false)).0, TOO_MANY, "3 rooms an address");
    assert_eq!(t.joined("203.0.113.10:1", &create_room(1, 4, "x", false)).0, JOINED);
    assert_eq!(t.joined("203.0.113.11:1", &create_room(1, 4, "x", false)).0, TOO_MANY, "--max-rooms");
}

#[test]
fn one_room_per_account() {
    let mut t = T::new(|_| {});
    t.auth(A, "uid-ann", "Ann", "0.8.0");
    let code = t.joined(A, &create_room(1, 4, "", false)).2;
    let again = t.joined(A, &create_room(1, 4, "", false));
    assert_eq!(again.0, JOINED, "creating again leaves the first room");
    assert_ne!(again.2, code);
    assert_eq!(t.l.status().rooms, 1);
}

#[test]
fn relay_by_slot_and_to_all() {
    let mut t = T::open();
    let code = t.joined(A, &create_room(1, 4, "Ann", false)).2;
    t.joined(B, &join_room(1, &code, "Bee"));
    t.joined(C, &join_room(1, &code, "Cy"));
    let out = t.send(A, &relay_from_game(UDP_RELAY, 77, 2, &[1, 0, 2, 0, 0xAB]));
    assert_eq!(out, vec![(addr(C), relay(UDP_RELAY, 77, 2, 0, &[1, 0, 2, 0, 0xAB]))]);
    let out = t.send(B, &relay_from_game(LDN_RELAY, 5, ALL, b"hello"));
    let to: HashSet<SocketAddr> = out.iter().map(|(a, _)| *a).collect();
    assert_eq!(to, [addr(A), addr(C)].into());
    assert!(out.iter().all(|(_, p)| *p == relay(LDN_RELAY, 5, ALL, 1, b"hello")));
    assert!(t.send(A, &relay_from_game(UDP_RELAY, 1, 3, &[0; 4])).is_empty(), "nobody in slot 3");
    assert!(t.send("192.0.2.200:1", &relay_from_game(UDP_RELAY, 1, 0, &[0; 4])).is_empty(), "not in a room");
    assert_eq!(t.l.totals().relay_packets, 3);
}

#[test]
fn relay_over_its_budget_is_dropped() {
    let mut t = T::open();
    let code = t.joined(A, &create_room(1, 4, "Ann", false)).2;
    t.joined(B, &join_room(1, &code, "Bee"));
    let big = vec![0; 1000];
    let sent: usize = (0..200).map(|_| t.send(A, &relay_from_game(UDP_RELAY, 1, 1, &big)).len()).sum();
    // 96 KiB saved up: 98 packets of 1002 bytes
    assert_eq!(sent, 98);
    t.later(1);
    assert_eq!(t.send(A, &relay_from_game(UDP_RELAY, 1, 1, &big)).len(), 1, "refilled");
    assert_eq!(t.send(B, &relay_from_game(UDP_RELAY, 1, 0, &big)).len(), 1, "each member its own");
}

#[test]
fn peer_lists_carry_no_address_unless_direct() {
    for direct in [false, true] {
        let mut t = T::new(|o| (o.require_ticket, o.direct) = (false, direct));
        let code = t.joined(A, &create_room(1, 4, "Ann", false)).2;
        t.send(A, &peer_lan(1, 0x0A00_A8C0, 0x1234));
        let out = t.send(B, &join_room(1, &code, "Bee"));
        let lists: Vec<&Vec<u8>> = out.iter().filter(|(_, p)| p[4] == PEER_LIST).map(|(_, p)| p).collect();
        assert_eq!(lists.len(), 2, "to each member");
        let peers = read_peer_list(lists[0]).unwrap();
        assert_eq!(peers.iter().map(|p| p.slot).collect::<Vec<_>>(), [0, 1]);
        if direct {
            let ann = Peer { slot: 0, ip: [198, 51, 100, 1], port: 5000, lan_ip: 0x0A00_A8C0, lan_port: 0x1234 };
            assert_eq!(peers[0], ann);
        } else {
            assert!(peers.iter().all(|p| *p == Peer { slot: p.slot, ..Peer::default() }), "{peers:?}");
        }
        let out = t.send(B, &packet(KEEPALIVE, 0, 3, b""));
        assert_eq!(out[0], (addr(B), keepalive_ack(3, true, 2, 4)));
        assert_eq!(out[1].1[4], PEER_LIST, "and the peers, to the asker only");
        assert_eq!(out.len(), 2);
    }
}

#[test]
fn unsigned_players_must_sign_in_first() {
    let mut t = T::new(|_| {});
    assert_eq!(t.joined(A, &create_room(1, 4, "Ann", false)).0, SIGN_IN);
    assert_eq!(t.joined(A, &join_room(1, "ABCDEF", "Ann")).0, NO_ROOM, "no such room first");
    assert_eq!(t.list(A), vec![], "nothing listed");
    assert!(t.send(A, &packet(SCAN_PUBLIC, 0, 1, b"")).is_empty());
    assert_eq!(t.answer(A, &packet(KEEPALIVE, 0, 2, b""), KEEPALIVE_ACK), keepalive_ack(2, false, 0, 0));
    assert_eq!(t.auth(A, "uid-ann", "Ann", "0.8.0"), (AUTH_OK, "Ann".into(), 600));
    let code = t.joined(A, &create_room(1, 4, "Whoever", false)).2;
    assert_eq!(t.joined(B, &join_room(1, &code, "Bee")).0, SIGN_IN);
    assert!(t.send(B, &relay_from_game(LDN_RELAY, 1, 0, b"x")).is_empty());
    t.auth(B, "uid-bee", "Bee", "0.8.0");
    assert_eq!(t.joined(B, &join_room(1, &code, "Whoever")).0, JOINED);
    assert_eq!(t.list(B)[0].1, "Ann", "the gamertag, not the packet's name");
}

#[test]
fn bad_tickets_and_versions() {
    let mut t = T::new(|o| o.min_version = Some("0.8.0".into()));
    let bad = auth(1, ticket::sign(b"another secret!!", &format!("u|Ann|{}", UNIX + 600)).as_bytes(), "0.8.0");
    assert_eq!(read_auth_resp(&t.answer(A, &bad, AUTH_RESP)).unwrap().0, AUTH_INVALID);
    let old = auth(1, ticket::sign(SECRET, &format!("u|Ann|{UNIX}")).as_bytes(), "0.8.0");
    assert_eq!(read_auth_resp(&t.answer(A, &old, AUTH_RESP)).unwrap().0, AUTH_INVALID);
    assert_eq!(read_auth_resp(&t.answer(A, &packet(AUTH, 0, 1, b"\x05"), AUTH_RESP)).unwrap().0, AUTH_INVALID);
    assert_eq!(t.auth(A, "u", "Ann", "0.7.9").0, AUTH_VERSION);
    assert_eq!(t.auth(A, "u", "Ann", "beta").0, AUTH_VERSION);
    assert_eq!(t.auth(A, "u", "Ann", "0.10.0").0, AUTH_OK);
    assert!(at_least("0.8", "0.8.0") && at_least("1.0.0", "0.9.9") && !at_least("0.8.0", "0.8.1"));
}

#[test]
fn another_version_is_another_lobby() {
    let mut t = T::new(|_| {});
    t.auth(A, "uid-ann", "Ann", "0.8.0");
    t.auth(B, "uid-bee", "Bee", "0.9.0");
    let code = t.joined(A, &create_room(1, 4, "", false)).2;
    assert_eq!(t.joined(B, &join_room(1, &code, "")).0, OTHER_VERSION);
    assert_eq!(t.list(B), vec![]);
    t.send(A, &packet(SET_LDN_INFO, 0, 1, &[1; LDN_INFO]));
    assert!(t.send(B, &packet(SCAN_PUBLIC, 0, 1, b"")).is_empty());
    assert!(t.send(C, &packet(SCAN_PUBLIC, 0, 1, b"")).is_empty(), "unsigned: nothing");
    t.auth(C, "uid-cy", "Cy", "0.8.0");
    let scanned = t.send(C, &packet(SCAN_PUBLIC, 0, 4, b""));
    assert_eq!(scanned, vec![(addr(C), scan_resp(4, &code, &[1; LDN_INFO]))]);
}

#[test]
fn one_address_per_account() {
    let mut t = T::new(|_| {});
    t.auth(A, "uid-ann", "Ann", "0.8.0");
    t.auth(B, "uid-bee", "Bee", "0.8.0");
    let code = t.joined(A, &create_room(1, 4, "", false)).2;
    t.joined(B, &join_room(1, &code, ""));
    // Bee signs in again from another address: the old one leaves her room and is unbound
    assert_eq!(t.auth(C, "uid-bee", "Bee", "0.8.0").0, AUTH_OK);
    assert_eq!(t.players(), ["Ann"]);
    assert!(t.l.take_records().iter().any(|r| matches!(r, Record::Left { uid, .. } if uid == "uid-bee")));
    assert!(t.send(B, &relay_from_game(LDN_RELAY, 1, 0, b"x")).is_empty());
    assert_eq!(t.joined(B, &join_room(1, &code, "")).0, SIGN_IN, "unbound");
    assert_eq!(t.joined(C, &join_room(1, &code, "")).0, JOINED);
    // refreshing from the same address keeps the room
    assert_eq!(t.auth(C, "uid-bee", "Bee2", "0.8.0"), (AUTH_OK, "Bee2".into(), 600));
    assert_eq!(t.players(), ["Ann", "Bee2"]);
    assert_eq!(t.l.accounts(), ["uid-ann", "uid-bee"]);
}

#[test]
fn bindings_time_out() {
    let mut t = T::new(|_| {});
    t.auth(A, "uid-ann", "Ann", "0.8.0");
    let code = t.joined(A, &create_room(1, 4, "", false)).2;
    t.later(15);
    t.send(A, &packet(KEEPALIVE, 0, 1, b""));
    t.later(15);
    t.l.sweep(t.now, UNIX);
    assert_eq!(t.l.status().rooms, 1, "kept alive");
    t.later(21);
    t.l.sweep(t.now, UNIX);
    assert_eq!(t.l.status(), Status { players: 1, rooms: 0, playing: 0 }, "out of the room; still bound");
    t.later(40);
    t.l.sweep(t.now, UNIX);
    assert_eq!(t.l.status().players, 0, "60 s without a packet: unbound");
    assert_eq!(t.joined(A, &join_room(1, &code, "")).0, NO_ROOM);
    assert_eq!(t.joined(A, &create_room(1, 4, "", false)).0, SIGN_IN);
}

/// Two signed-in players in a room.
fn two_in_a_room() -> T {
    let mut t = T::new(|_| {});
    t.auth(A, "uid-ann", "Ann", "0.8.0");
    t.auth(B, "uid-bee", "Bee", "0.8.0");
    let code = t.joined(A, &create_room(1, 4, "", false)).2;
    t.joined(B, &join_room(1, &code, ""));
    t.l.take_records();
    t
}

#[test]
fn a_match_needs_traffic_both_ways() {
    let mut t = two_in_a_room();
    for _ in 0..100 {
        t.send(A, &relay_from_game(UDP_RELAY, 1, 1, &[0; 8]));
    }
    for _ in 0..(CONFIRM - 1) {
        t.send(B, &relay_from_game(UDP_RELAY, 1, ALL, &[0; 8]));
    }
    assert_eq!(t.l.status().playing, 0, "one way only");
    assert!(t.l.take_records().is_empty());
    t.send(B, &relay_from_game(LDN_RELAY, 1, 0, b"x"));
    assert_eq!(t.l.status().playing, 2, "confirmed");
    let r = t.l.take_records();
    assert!(
        matches!(&r[..], [Record::MatchStarted { players, at: UNIX, .. }] if players == &["uid-ann", "uid-bee"]),
        "{r:?}"
    );
    assert_eq!(t.l.seen().lobbies[0].state, "playing");
    assert_eq!(t.l.totals().matches, 1);
    // a third joins: in the match too; the second leaves: it goes on with two
    t.auth(C, "uid-cy", "Cy", "0.8.0");
    let code = t.l.rooms.values().next().unwrap().code.clone();
    t.joined(C, &join_room(1, &code, ""));
    assert!(t.l.take_records().iter().any(|r| matches!(r, Record::MatchJoined { uid, .. } if uid == "uid-cy")));
    t.send(B, &packet(LEAVE_ROOM, 0, 1, b""));
    assert!(!t.l.take_records().iter().any(|r| matches!(r, Record::MatchEnded { .. })));
    t.send(C, &packet(LEAVE_ROOM, 0, 1, b""));
    assert!(t.l.take_records().iter().any(|r| matches!(r, Record::MatchEnded { .. })), "fewer than two");
    assert_eq!(t.l.status().playing, 0);
}

#[test]
fn unsigned_players_make_no_match() {
    let mut t = T::open();
    let code = t.joined(A, &create_room(1, 4, "Ann", false)).2;
    t.joined(B, &join_room(1, &code, "Bee"));
    for _ in 0..50 {
        t.send(A, &relay_from_game(UDP_RELAY, 1, 1, &[0; 8]));
        t.send(B, &relay_from_game(UDP_RELAY, 1, 0, &[0; 8]));
    }
    assert_eq!(t.l.status().playing, 0);
}

#[test]
fn the_host_leaving_ends_the_match() {
    let mut t = two_in_a_room();
    for _ in 0..CONFIRM {
        t.send(A, &relay_from_game(UDP_RELAY, 1, 1, &[0; 8]));
        t.send(B, &relay_from_game(UDP_RELAY, 1, 0, &[0; 8]));
    }
    t.l.take_records();
    t.send(A, &packet(LEAVE_ROOM, 0, 1, b""));
    let r = t.l.take_records();
    assert!(matches!(r.last(), Some(Record::RoomClosed { .. })));
    assert!(r.iter().any(|r| matches!(r, Record::MatchEnded { .. })));
}

#[test]
fn the_seat_check_bars() {
    let mut t = two_in_a_room();
    assert!(t.l.bar("uid-bee", UNIX + 700, UNIX));
    assert_eq!(t.players(), ["Ann"]);
    assert_eq!(t.auth(B, "uid-bee", "Bee", "0.8.0").0, AUTH_BARRED, "its tickets are refused");
    assert!(!t.l.bar("uid-nobody", UNIX + 700, UNIX));
    t.l.unbar("uid-bee");
    assert_eq!(t.auth(B, "uid-bee", "Bee", "0.8.0").0, AUTH_OK, "a new sign-in lifts it");
    // barred while signed in by address: the authorization goes too
    t.l.authorize(ip("192.0.2.50"), "uid-dee", "Dee", UNIX + 600, UNIX);
    assert!(t.l.accounts().contains(&"uid-dee".to_string()), "the seat check asks about it");
    t.l.bar("uid-dee", UNIX + 700, UNIX);
    assert_eq!(t.joined("192.0.2.50:1", &create_room(1, 4, "Dee", false)).0, SIGN_IN);
}

// ---- sign-in by address -------------------------------------------------------------------------

#[test]
fn one_ip_one_account() {
    let mut t = T::new(|_| {});
    t.l.authorize(ip("198.51.100.1"), "uid-ann", "Ann", UNIX + 600, UNIX);
    let code = t.joined(A, &create_room(1, 4, "anything", false)).2;
    assert_eq!(t.players(), ["Ann"], "the gamertag");
    let r = t.l.take_records();
    assert!(r
        .iter()
        .any(|r| matches!(r, Record::RoomOpened { host: Some(h), version, .. } if h == "uid-ann" && version == V1)));
    // another address at the same IP never takes the account bound to the first
    assert_eq!(t.joined("198.51.100.1:6000", &join_room(1, &code, "Ann")).0, SIGN_IN);
    // AUTH clients are another version group
    t.auth(B, "uid-bee", "Bee", "0.8.0");
    assert_eq!(t.joined(B, &join_room(1, &code, "")).0, OTHER_VERSION);
    assert_eq!(t.list(B), vec![]);
    // the binding outlives the authorization while packets come
    t.l.sweep(t.now, UNIX + 601);
    assert_eq!(t.l.status().rooms, 1);
    t.l.authorize(ip("198.51.100.9"), "uid-cy", "Cy", UNIX + 600, UNIX);
    assert_eq!(t.list("198.51.100.9:1"), vec![(code, "Ann".into(), 1, 4)], "an authorized IP sees the v1 rooms");
}

#[test]
fn two_accounts_at_one_ip_by_name() {
    let mut t = T::new(|_| {});
    let home = ip("198.51.100.7");
    t.l.authorize(home, "uid-ann", "Ann", UNIX + 600, UNIX);
    t.l.authorize(home, "uid-bee", "Bee", UNIX + 600, UNIX);
    let code = t.joined("198.51.100.7:1", &create_room(1, 4, " ann ", false)).2;
    assert_eq!(t.players(), ["Ann"], "the name in the packet, though Bee signed in last");
    assert_eq!(t.joined("198.51.100.7:2", &join_room(1, &code, "BEE")).0, JOINED);
    assert_eq!(t.players(), ["Ann", "Bee"]);
}

#[test]
fn a_shared_address_falls_back_to_the_last_sign_in() {
    let mut t = T::new(|_| {});
    let nat = ip("100.64.0.1");
    t.l.authorize(nat, "uid-ann", "Ann", UNIX + 600, UNIX);
    t.l.authorize(nat, "uid-bee", "Bee", UNIX + 600, UNIX);
    t.l.authorize(nat, "uid-cy", "Cy", UNIX + 600, UNIX);
    // no gamertag matches: the last to sign in who has no address yet
    let code = t.joined("100.64.0.1:1", &create_room(1, 4, "Player", false)).2;
    assert_eq!(t.players(), ["Cy"]);
    // "Cy" again, from another address: Cy is taken, so the last free one
    assert_eq!(t.joined("100.64.0.1:2", &join_room(1, &code, "Cy")).0, JOINED);
    assert_eq!(t.players(), ["Cy", "Bee"]);
    assert_eq!(t.joined("100.64.0.1:3", &join_room(1, &code, "x")).0, JOINED);
    assert_eq!(t.players(), ["Cy", "Bee", "Ann"]);
    assert_eq!(t.joined("100.64.0.1:4", &join_room(1, &code, "Ann")).0, SIGN_IN, "all three are bound");
}

#[test]
fn no_authorization_is_status_4() {
    let mut t = T::new(|_| {});
    assert_eq!(t.joined(A, &create_room(1, 4, "Ann", false)).0, SIGN_IN, "nothing at this IP");
    t.l.authorize(ip("198.51.100.1"), "uid-cy", "Cy", UNIX, UNIX);
    assert_eq!(t.joined(A, &create_room(1, 4, "Cy", false)).0, SIGN_IN, "expired");
    t.l.authorize(ip("198.51.100.2"), "uid-cy", "Cy", UNIX + 600, UNIX);
    assert_eq!(t.joined(A, &create_room(1, 4, "Cy", false)).0, SIGN_IN, "another IP");
}

#[test]
fn a_new_sign_in_replaces_the_authorization() {
    let mut t = T::new(|_| {});
    t.l.authorize(ip("198.51.100.1"), "uid-ann", "Ann", UNIX + 600, UNIX);
    let code = t.joined(A, &create_room(1, 4, "", false)).2;
    t.l.authorize(ip("198.51.100.2"), "uid-bee", "Bee", UNIX + 600, UNIX);
    t.joined(B, &join_room(1, &code, ""));
    // Bee signs in again from the same IP: her game plays on, renamed
    t.l.authorize(ip("198.51.100.2"), "uid-bee", "Bea", UNIX + 900, UNIX);
    assert_eq!(t.players(), ["Ann", "Bea"]);
    // then from another IP: the old address leaves the room, and the old IP is no longer hers
    t.l.authorize(ip("198.51.100.3"), "uid-bee", "Bea", UNIX + 900, UNIX);
    assert_eq!(t.players(), ["Ann"]);
    assert!(t.l.take_records().iter().any(|r| matches!(r, Record::Left { uid, .. } if uid == "uid-bee")));
    assert_eq!(t.joined(B, &join_room(1, &code, "Bea")).0, SIGN_IN);
    assert_eq!(t.joined(C, &join_room(1, &code, "Bea")).0, JOINED);
}

#[test]
fn a_v1_match_signed_in_by_address() {
    let mut t = T::new(|_| {});
    t.l.authorize(ip("198.51.100.1"), "uid-ann", "Ann", UNIX + 600, UNIX);
    t.l.authorize(ip("198.51.100.2"), "uid-bee", "Bee", UNIX + 600, UNIX);
    let code = t.joined(A, &create_room(1, 4, "", false)).2;
    t.joined(B, &join_room(1, &code, ""));
    for _ in 0..CONFIRM {
        t.send(A, &relay_from_game(LDN_RELAY, 1, ALL, b"a"));
        t.send(B, &relay_from_game(LDN_RELAY, 1, ALL, b"b"));
    }
    assert_eq!(t.l.status().playing, 2);
}

// ---- flooding -----------------------------------------------------------------------------------

#[test]
fn a_flooding_address_is_refused_never_timed_out() {
    let mut t = T::new(|o| (o.require_ticket, o.flood) = (false, Mode::Enforce));
    let start = t.now;
    let mut answered = 0;
    for i in 0..2400u32 {
        t.now = start + Duration::from_millis(u64::from(i) * 25);
        answered += t.send(A, &packet(LIST_ROOMS, 0, 1, b"")).len();
    }
    assert!(answered < 1200, "over the budget, refused: {answered}");
    t.later(60);
    assert_eq!(t.send(A, &packet(LIST_ROOMS, 0, 1, b"")).len(), 1, "never timed out");
}

#[test]
fn a_flooding_player_is_kicked_and_timed_out() {
    let mut t = T::new(|o| o.flood = Mode::Enforce);
    t.auth(A, "uid-ann", "Ann", "0.8.0");
    t.joined(A, &create_room(1, 4, "", false));
    let start = t.now;
    for i in 0..2400u32 {
        t.now = start + Duration::from_millis(u64::from(i) * 25);
        t.send(A, &packet(KEEPALIVE, 0, 1, b""));
    }
    assert_eq!(t.l.status(), Status::default(), "kicked: out of the room, unbound");
    assert_eq!(t.auth(A, "uid-ann", "Ann", "0.8.0").0, AUTH_FLOODING);
    t.l.authorize(ip("198.51.100.1"), "uid-ann", "Ann", UNIX + 600, UNIX);
    assert_eq!(t.joined(A, &create_room(1, 4, "", false)).0, FLOODING);
    t.later(601);
    assert_eq!(t.auth(A, "uid-ann", "Ann", "0.8.0").0, AUTH_OK, "10 minutes later");
}

#[test]
fn watching_only_logs() {
    let mut t = T::new(|o| o.flood = Mode::Watch);
    t.auth(A, "uid-ann", "Ann", "0.8.0");
    let start = t.now;
    for i in 0..2400u32 {
        t.now = start + Duration::from_millis(u64::from(i) * 25);
        t.send(A, &packet(KEEPALIVE, 0, 1, b""));
    }
    assert_eq!(t.l.status().players, 1, "still here");
}

#[test]
fn relay_traffic_is_not_counted() {
    let mut t = T::new(|o| o.flood = Mode::Enforce);
    t.auth(A, "uid-ann", "Ann", "0.8.0");
    t.auth(B, "uid-bee", "Bee", "0.8.0");
    let code = t.joined(A, &create_room(1, 4, "", false)).2;
    t.joined(B, &join_room(1, &code, ""));
    for _ in 0..5000 {
        t.send(A, &relay_from_game(UDP_RELAY, 1, 1, &[0; 8]));
    }
    assert_eq!(t.answer(A, &packet(KEEPALIVE, 0, 1, b""), KEEPALIVE_ACK), keepalive_ack(1, true, 2, 4));
}

#[test]
fn stats_as_v1() {
    let mut t = T::open();
    t.joined(A, &create_room(1, 4, "Ann", false));
    let p = t.answer(B, &packet(STATS_REQ, 0, 3, b""), STATS_RESP);
    let v: serde_json::Value = serde_json::from_slice(&p[8..]).unwrap();
    let got = (v["v"].as_u64(), v["active_rooms_total"].as_u64(), v["total_rooms_created"].as_u64());
    assert_eq!(got, (Some(1), Some(1), Some(1)));
    assert!(t.send(B, &packet(STATS_REQ, 0, 3, b"")).is_empty(), "twice in half a second");
}

#[test]
fn shutting_down_closes_everything() {
    let mut t = two_in_a_room();
    for _ in 0..CONFIRM {
        t.send(A, &relay_from_game(UDP_RELAY, 1, 1, &[0; 8]));
        t.send(B, &relay_from_game(UDP_RELAY, 1, 0, &[0; 8]));
    }
    t.l.close_all(UNIX + 5);
    let r = t.l.take_records();
    assert!(r.iter().any(|r| matches!(r, Record::MatchEnded { at, .. } if *at == UNIX + 5)));
    assert!(matches!(r.last(), Some(Record::RoomClosed { .. })));
    assert_eq!(t.l.status().rooms, 0);
}

#[test]
fn the_portal_sees_no_code_or_address() {
    let mut t = two_in_a_room();
    t.auth(C, "uid-cy", "Cy", "0.8.0");
    let seen = t.l.seen();
    assert_eq!(seen.online, 3);
    assert_eq!(seen.lobbies, vec![Shown { state: "waiting", capacity: 4, players: vec!["Ann".into(), "Bee".into()] }]);
    assert_eq!(seen.idle, ["Cy"]);
}
