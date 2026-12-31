// SPDX-License-Identifier: AGPL-3.0-or-later
// After SuperstarsRecomp's tools/lobby_server.py (protocol MPLB v1), whose packet layouts this keeps byte for byte.
//! The packets of protocol MPLB v1, and the two this server adds (AUTH and AUTH_RESP).
//!
//! Every packet starts with an 8-byte header, little-endian `<IBBH`: magic `0x424C504D` ("MPLB"), type, flags, seq.
//! A packet is at most [`MAX_PACKET`] bytes.
//!
//! | Type | Name | Payload |
//! | --- | --- | --- |
//! | 0x01 | CREATE_ROOM | u8 max players, char name[32]; flags bit 0: private |
//! | 0x02 | JOIN_ROOM | char code[8], char name[32] |
//! | 0x03 | LEAVE_ROOM | - |
//! | 0x04 | LIST_ROOMS | - |
//! | 0x05 | KEEPALIVE | - |
//! | 0x06 | SET_LDN_INFO | the host's network info, 1152 bytes |
//! | 0x07 | SCAN_PUBLIC | - |
//! | 0x08 | PEER_LAN | u32 LAN IP (as the game holds it), u16 LAN port |
//! | 0x09 | STATS_REQ | - |
//! | 0x0A | AUTH | u16 ticket length, ticket (1024 at most), u8 version length, version (32 at most, ASCII) |
//! | 0x10 | LDN_RELAY | u8 destination slot (0xFF: all), u8 (ignored), body; out: u8 destination, u8 source, body |
//! | 0x11 | UDP_RELAY | the same, with u16 source port, u16 destination port, datagram (6 bytes at least) |
//! | 0x81 | ROOM_JOINED | u8 status, u8 slot, char code[8], u8 players, u8 max players |
//! | 0x84 | ROOM_LIST | u8 count, then per room: char code[8], char host[32], u8 players, u8 max, u16 0 |
//! | 0x85 | KEEPALIVE_ACK | u8 players, u8 max players; flags 1: not in a room |
//! | 0x87 | SCAN_PUBLIC_RESP | char code[8], the room's network info (1152 bytes); one packet per room |
//! | 0x88 | PEER_LIST | u8 count, then per member: u8 slot, public IP (4 bytes, network order), u16 BE port, u32 LE LAN IP, u16 LE LAN port |
//! | 0x89 | STATS_RESP | JSON |
//! | 0x8A | AUTH_RESP | u8 status, char name[32], u32 seconds until the ticket expires |
//!
//! ROOM_JOINED's status: 0 joined, 1 no such room, 2 full, 3 too many rooms, 4 sign in first, 5 another version,
//! 6 timed out for flooding. AUTH_RESP's: see [`AUTH_OK`] and the constants after it.

pub const MAGIC: u32 = 0x424C_504D;
pub const HEADER: usize = 8;
pub const MAX_PACKET: usize = 4096;
pub const NAME: usize = 32;
pub const CODE: usize = 8;
pub const LDN_INFO: usize = 1152;
pub const MAX_TICKET: usize = 1024;
pub const MAX_VERSION: usize = 32;
/// Rooms in a ROOM_LIST, and SCAN_PUBLIC answers, at most.
pub const MAX_LISTED: usize = 24;
/// A relay packet to every other member of the room.
pub const ALL: u8 = 0xFF;

// Client -> server
pub const CREATE_ROOM: u8 = 0x01;
pub const JOIN_ROOM: u8 = 0x02;
pub const LEAVE_ROOM: u8 = 0x03;
pub const LIST_ROOMS: u8 = 0x04;
pub const KEEPALIVE: u8 = 0x05;
pub const SET_LDN_INFO: u8 = 0x06;
pub const SCAN_PUBLIC: u8 = 0x07;
pub const PEER_LAN: u8 = 0x08;
pub const STATS_REQ: u8 = 0x09;
pub const AUTH: u8 = 0x0A;
// Server -> client
pub const ROOM_JOINED: u8 = 0x81;
pub const ROOM_LIST: u8 = 0x84;
pub const KEEPALIVE_ACK: u8 = 0x85;
pub const SCAN_PUBLIC_RESP: u8 = 0x87;
pub const PEER_LIST: u8 = 0x88;
pub const STATS_RESP: u8 = 0x89;
pub const AUTH_RESP: u8 = 0x8A;
// Both ways
pub const LDN_RELAY: u8 = 0x10;
pub const UDP_RELAY: u8 = 0x11;

// ROOM_JOINED's status
pub const JOINED: u8 = 0;
pub const NO_ROOM: u8 = 1;
pub const FULL: u8 = 2;
pub const TOO_MANY: u8 = 3;
pub const SIGN_IN: u8 = 4;
pub const OTHER_VERSION: u8 = 5;
pub const FLOODING: u8 = 6;

// AUTH_RESP's status
pub const AUTH_OK: u8 = 0;
pub const AUTH_INVALID: u8 = 1;
pub const AUTH_BARRED: u8 = 2;
pub const AUTH_FLOODING: u8 = 3;
pub const AUTH_VERSION: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: u8,
    pub flags: u8,
    pub seq: u16,
}

/// What a client sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    Create {
        max_players: u8,
        name: String,
        private: bool,
    },
    Join {
        code: String,
        name: String,
    },
    Leave,
    List,
    Keepalive,
    SetLdnInfo(&'a [u8]),
    ScanPublic,
    PeerLan {
        ip: u32,
        port: u16,
    },
    Stats,
    /// The ticket and the version; `None`: an AUTH that does not read.
    Auth(Option<(&'a [u8], &'a [u8])>),
    /// LDN_RELAY or UDP_RELAY (`kind`): the destination slot and what follows the two slot bytes.
    Relay {
        kind: u8,
        dst: u8,
        rest: &'a [u8],
    },
}

/// The text of a fixed-size field: up to its first NUL, trimmed.
pub fn clean_str(raw: &[u8]) -> String {
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).trim().to_string()
}

/// `text` in a field of `size` bytes: `size - 1` at most, NUL-padded.
pub fn pack_str(text: &str, size: usize) -> Vec<u8> {
    let mut b = text.as_bytes()[..text.len().min(size - 1)].to_vec();
    b.resize(size, 0);
    b
}

pub fn header(kind: u8, flags: u8, seq: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&MAGIC.to_le_bytes());
    p.extend_from_slice(&[kind, flags]);
    p.extend_from_slice(&seq.to_le_bytes());
    p
}

pub fn packet(kind: u8, flags: u8, seq: u16, body: &[u8]) -> Vec<u8> {
    let mut p = header(kind, flags, seq);
    p.extend_from_slice(body);
    p
}

/// The header and payload of a datagram of this protocol.
pub fn split(data: &[u8]) -> Option<(Header, &[u8])> {
    if data.len() < HEADER || data.len() > MAX_PACKET {
        return None;
    }
    if u32::from_le_bytes(data[..4].try_into().ok()?) != MAGIC {
        return None;
    }
    let seq = u16::from_le_bytes([data[6], data[7]]);
    Some((Header { kind: data[4], flags: data[5], seq }, &data[HEADER..]))
}

/// A client's datagram, read; `None` for anything else (dropped, as v1 does).
pub fn parse(data: &[u8]) -> Option<(Header, Request<'_>)> {
    let (h, p) = split(data)?;
    let r = match h.kind {
        CREATE_ROOM if p.len() > NAME => {
            Request::Create { max_players: p[0], name: clean_str(&p[1..1 + NAME]), private: h.flags & 1 != 0 }
        }
        JOIN_ROOM if p.len() >= CODE + NAME => {
            Request::Join { code: clean_str(&p[..CODE]).to_uppercase(), name: clean_str(&p[CODE..CODE + NAME]) }
        }
        LEAVE_ROOM => Request::Leave,
        LIST_ROOMS => Request::List,
        KEEPALIVE => Request::Keepalive,
        SET_LDN_INFO if p.len() >= LDN_INFO => Request::SetLdnInfo(&p[..LDN_INFO]),
        SCAN_PUBLIC => Request::ScanPublic,
        PEER_LAN if p.len() >= 6 => {
            Request::PeerLan { ip: u32::from_le_bytes(p[..4].try_into().ok()?), port: u16::from_le_bytes([p[4], p[5]]) }
        }
        STATS_REQ => Request::Stats,
        AUTH => Request::Auth(auth_fields(p)),
        LDN_RELAY if p.len() >= 2 => Request::Relay { kind: LDN_RELAY, dst: p[0], rest: &p[2..] },
        UDP_RELAY if p.len() >= 6 => Request::Relay { kind: UDP_RELAY, dst: p[0], rest: &p[2..] },
        _ => return None,
    };
    Some((h, r))
}

fn auth_fields(p: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = usize::from(u16::from_le_bytes([*p.first()?, *p.get(1)?]));
    if n > MAX_TICKET {
        return None;
    }
    let ticket = p.get(2..2 + n)?;
    let v = usize::from(*p.get(2 + n)?);
    if v > MAX_VERSION {
        return None;
    }
    let version = p.get(3 + n..3 + n + v)?;
    version.iter().all(|b| b.is_ascii_graphic()).then_some((ticket, version))
}

// ---- server -> client --------------------------------------------------------------------------

pub fn room_joined(seq: u16, status: u8, slot: u8, code: &str, count: u8, max: u8) -> Vec<u8> {
    let mut p = header(ROOM_JOINED, 0, seq);
    p.extend_from_slice(&[status, slot]);
    p.extend_from_slice(&pack_str(code, CODE));
    p.extend_from_slice(&[count, max]);
    p
}

/// A listed room: code, host, players, max players.
pub struct Listed<'a> {
    pub code: &'a str,
    pub host: &'a str,
    pub count: u8,
    pub max: u8,
}

pub fn room_list(seq: u16, rooms: &[Listed<'_>]) -> Vec<u8> {
    let mut p = header(ROOM_LIST, 0, seq);
    p.push(rooms.len() as u8);
    for r in rooms {
        p.extend_from_slice(&pack_str(r.code, CODE));
        p.extend_from_slice(&pack_str(r.host, NAME));
        p.extend_from_slice(&[r.count, r.max, 0, 0]);
    }
    p
}

pub fn keepalive_ack(seq: u16, in_room: bool, count: u8, max: u8) -> Vec<u8> {
    packet(KEEPALIVE_ACK, u8::from(!in_room), seq, &[count, max])
}

/// A member in a PEER_LIST: zeros for every address when the server relays everything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    pub slot: u8,
    /// The public IP, in network order.
    pub ip: [u8; 4],
    pub port: u16,
    pub lan_ip: u32,
    pub lan_port: u16,
}

pub const PEER: usize = 13;

pub fn peer_list(peers: &[Peer]) -> Vec<u8> {
    let mut p = header(PEER_LIST, 0, 0);
    p.push(peers.len() as u8);
    for e in peers {
        p.push(e.slot);
        p.extend_from_slice(&e.ip);
        p.extend_from_slice(&e.port.to_be_bytes());
        p.extend_from_slice(&e.lan_ip.to_le_bytes());
        p.extend_from_slice(&e.lan_port.to_le_bytes());
    }
    p
}

pub fn scan_resp(seq: u16, code: &str, info: &[u8]) -> Vec<u8> {
    let mut p = header(SCAN_PUBLIC_RESP, 0, seq);
    p.extend_from_slice(&pack_str(code, CODE));
    p.extend_from_slice(info);
    p
}

pub fn stats_resp(seq: u16, json: &str) -> Vec<u8> {
    packet(STATS_RESP, 0, seq, json.as_bytes())
}

/// A relay packet as it goes out: the destination slot, then the sender's.
pub fn relay(kind: u8, seq: u16, dst: u8, src: u8, rest: &[u8]) -> Vec<u8> {
    let mut p = header(kind, 0, seq);
    p.extend_from_slice(&[dst, src]);
    p.extend_from_slice(rest);
    p
}

pub fn auth_resp(seq: u16, status: u8, name: &str, secs: u32) -> Vec<u8> {
    let mut p = header(AUTH_RESP, 0, seq);
    p.push(status);
    p.extend_from_slice(&pack_str(name, NAME));
    p.extend_from_slice(&secs.to_le_bytes());
    p
}

// ---- client -> server (what a game sends: the tests', and a reference for clients) ----------------

pub fn create_room(seq: u16, max_players: u8, name: &str, private: bool) -> Vec<u8> {
    let mut p = header(CREATE_ROOM, u8::from(private), seq);
    p.push(max_players);
    p.extend_from_slice(&pack_str(name, NAME));
    p
}

pub fn join_room(seq: u16, code: &str, name: &str) -> Vec<u8> {
    let mut p = header(JOIN_ROOM, 0, seq);
    p.extend_from_slice(&pack_str(code, CODE));
    p.extend_from_slice(&pack_str(name, NAME));
    p
}

pub fn auth(seq: u16, ticket: &[u8], version: &str) -> Vec<u8> {
    let mut p = header(AUTH, 0, seq);
    p.extend_from_slice(&(ticket.len() as u16).to_le_bytes());
    p.extend_from_slice(ticket);
    p.push(version.len() as u8);
    p.extend_from_slice(version.as_bytes());
    p
}

pub fn peer_lan(seq: u16, ip: u32, port: u16) -> Vec<u8> {
    let mut p = header(PEER_LAN, 0, seq);
    p.extend_from_slice(&ip.to_le_bytes());
    p.extend_from_slice(&port.to_le_bytes());
    p
}

/// A relay packet as a game sends it (its second byte is not read).
pub fn relay_from_game(kind: u8, seq: u16, dst: u8, rest: &[u8]) -> Vec<u8> {
    relay(kind, seq, dst, 0, rest)
}

// ---- reading answers (tests) -------------------------------------------------------------------

/// ROOM_JOINED: (status, slot, code, players, max).
pub fn read_room_joined(data: &[u8]) -> Option<(u8, u8, String, u8, u8)> {
    let (h, p) = split(data)?;
    (h.kind == ROOM_JOINED && p.len() >= 12).then(|| (p[0], p[1], clean_str(&p[2..10]), p[10], p[11]))
}

/// AUTH_RESP: (status, name, seconds).
pub fn read_auth_resp(data: &[u8]) -> Option<(u8, String, u32)> {
    let (h, p) = split(data)?;
    (h.kind == AUTH_RESP && p.len() >= 1 + NAME + 4)
        .then(|| (p[0], clean_str(&p[1..1 + NAME]), u32::from_le_bytes(p[1 + NAME..5 + NAME].try_into().unwrap())))
}

/// PEER_LIST's members.
pub fn read_peer_list(data: &[u8]) -> Option<Vec<Peer>> {
    let (h, p) = split(data)?;
    if h.kind != PEER_LIST || p.is_empty() || p.len() < 1 + PEER * usize::from(p[0]) {
        return None;
    }
    let entries = p[1..].as_chunks::<PEER>().0.iter().take(usize::from(p[0]));
    Some(
        entries
            .map(|e| Peer {
                slot: e[0],
                ip: e[1..5].try_into().unwrap(),
                port: u16::from_be_bytes([e[5], e[6]]),
                lan_ip: u32::from_le_bytes(e[7..11].try_into().unwrap()),
                lan_port: u16::from_le_bytes([e[11], e[12]]),
            })
            .collect(),
    )
}

/// ROOM_LIST's rooms: (code, host, players, max).
pub fn read_room_list(data: &[u8]) -> Option<Vec<(String, String, u8, u8)>> {
    let (h, p) = split(data)?;
    if h.kind != ROOM_LIST || p.is_empty() {
        return None;
    }
    let entries = p[1..].as_chunks::<44>().0.iter().take(usize::from(p[0]));
    Some(entries.map(|e| (clean_str(&e[..8]), clean_str(&e[8..40]), e[40], e[41])).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header() {
        let p = packet(KEEPALIVE, 3, 0x1234, b"");
        assert_eq!(p, [0x4D, 0x50, 0x4C, 0x42, KEEPALIVE, 3, 0x34, 0x12]);
        assert_eq!(&p[..4], b"MPLB");
        assert_eq!(split(&p), Some((Header { kind: KEEPALIVE, flags: 3, seq: 0x1234 }, &[][..])));
        let mut bad = p.clone();
        bad[0] = 0;
        assert_eq!(split(&bad), None);
        assert_eq!(split(&p[..7]), None);
        assert_eq!(split(&[p.clone(), vec![0; MAX_PACKET]].concat()), None, "too long");
        assert!(split(&[p, vec![0; MAX_PACKET - HEADER]].concat()).is_some());
    }

    #[test]
    fn strings() {
        assert_eq!(pack_str("abc", 5), b"abc\0\0");
        assert_eq!(pack_str("abcdefgh", 5), b"abcd\0");
        assert_eq!(clean_str(b" ab \0zz"), "ab");
        assert_eq!(clean_str(b"abcd"), "abcd");
    }

    #[test]
    fn every_request() {
        let created = create_room(7, 4, "Ann", true);
        let (h, r) = parse(&created).unwrap();
        assert_eq!((h.seq, r), (7, Request::Create { max_players: 4, name: "Ann".into(), private: true }));
        assert_eq!(
            parse(&create_room(7, 4, "Ann", false)).unwrap().1,
            Request::Create { max_players: 4, name: "Ann".into(), private: false }
        );
        assert_eq!(parse(&create_room(1, 4, "A", false)[..40]), None, "short");
        assert_eq!(
            parse(&join_room(2, "abc234", "Bee")).unwrap().1,
            Request::Join { code: "ABC234".into(), name: "Bee".into() }
        );
        assert_eq!(parse(&join_room(2, "ABC234", "Bee")[..47]), None);
        for (kind, r) in [
            (LEAVE_ROOM, Request::Leave),
            (LIST_ROOMS, Request::List),
            (KEEPALIVE, Request::Keepalive),
            (SCAN_PUBLIC, Request::ScanPublic),
            (STATS_REQ, Request::Stats),
        ] {
            assert_eq!(parse(&packet(kind, 0, 1, b"")).unwrap().1, r);
        }
        let info = vec![9; LDN_INFO + 5];
        assert_eq!(parse(&packet(SET_LDN_INFO, 0, 1, &info)).unwrap().1, Request::SetLdnInfo(&info[..LDN_INFO]));
        assert_eq!(parse(&packet(SET_LDN_INFO, 0, 1, &info[..LDN_INFO - 1])), None);
        assert_eq!(parse(&peer_lan(1, 0x0102_A8C0, 0x1234)).unwrap().1, Request::PeerLan { ip: 0x0102_A8C0, port: 0x1234 });
        assert_eq!(parse(&packet(PEER_LAN, 0, 1, &[1, 2, 3, 4, 5])), None);
        let ldn = relay_from_game(LDN_RELAY, 3, ALL, b"xy");
        assert_eq!(parse(&ldn).unwrap().1, Request::Relay { kind: LDN_RELAY, dst: ALL, rest: b"xy" });
        assert_eq!(parse(&packet(LDN_RELAY, 0, 1, &[1])), None);
        let udp = relay_from_game(UDP_RELAY, 3, 2, &[1, 0, 2, 0, 0xAA]);
        assert_eq!(parse(&udp).unwrap().1, Request::Relay { kind: UDP_RELAY, dst: 2, rest: &[1, 0, 2, 0, 0xAA] });
        assert_eq!(parse(&packet(UDP_RELAY, 0, 1, &[1, 0, 2, 0, 0])), None, "6 bytes at least");
        assert_eq!(parse(&packet(0x42, 0, 1, b"")), None);
    }

    #[test]
    fn auth_and_its_answer() {
        let p = auth(9, b"t.icket", "0.8.0");
        assert_eq!(&p[8..10], &7u16.to_le_bytes());
        let (h, r) = parse(&p).unwrap();
        assert_eq!((h.kind, h.seq, r), (AUTH, 9, Request::Auth(Some((&b"t.icket"[..], &b"0.8.0"[..])))));
        assert_eq!(parse(&p[..p.len() - 1]).unwrap().1, Request::Auth(None), "cut");
        assert_eq!(
            parse(&auth(9, &[b'x'; MAX_TICKET], "1")).unwrap().1,
            Request::Auth(Some((&[b'x'; MAX_TICKET][..], &b"1"[..])))
        );
        assert_eq!(parse(&auth(9, &[b'x'; MAX_TICKET + 1], "1")).unwrap().1, Request::Auth(None));
        assert_eq!(parse(&auth(9, b"t", &"9".repeat(33))).unwrap().1, Request::Auth(None));
        assert_eq!(parse(&auth(9, b"t", "0.8 beta")).unwrap().1, Request::Auth(None), "ASCII without spaces");
        assert_eq!(parse(&packet(AUTH, 0, 1, b"")).unwrap().1, Request::Auth(None));

        let a = auth_resp(9, AUTH_OK, "Ann", 600);
        assert_eq!(a.len(), HEADER + 1 + NAME + 4);
        assert_eq!(split(&a).unwrap().0, Header { kind: AUTH_RESP, flags: 0, seq: 9 });
        assert_eq!(read_auth_resp(&a), Some((AUTH_OK, "Ann".into(), 600)));
        assert_eq!(&a[9..13], b"Ann\0");
    }

    #[test]
    fn every_answer() {
        let j = room_joined(5, JOINED, 1, "ABC234", 2, 4);
        assert_eq!(j.len(), HEADER + 12);
        assert_eq!(read_room_joined(&j), Some((0, 1, "ABC234".into(), 2, 4)));
        assert_eq!(split(&j).unwrap().0.seq, 5);

        let l = room_list(6, &[Listed { code: "ABC234", host: "Ann", count: 1, max: 4 }]);
        assert_eq!(l.len(), HEADER + 1 + 44);
        assert_eq!(read_room_list(&l), Some(vec![("ABC234".into(), "Ann".into(), 1, 4)]));
        assert_eq!(read_room_list(&room_list(6, &[])), Some(vec![]));

        assert_eq!(keepalive_ack(3, true, 2, 4), packet(KEEPALIVE_ACK, 0, 3, &[2, 4]));
        assert_eq!(keepalive_ack(3, false, 0, 0), packet(KEEPALIVE_ACK, 1, 3, &[0, 0]));

        let peer = Peer { slot: 1, ip: [203, 0, 113, 5], port: 0x1234, lan_ip: 0x0102_A8C0, lan_port: 0x5678 };
        let pl = peer_list(&[peer]);
        assert_eq!(pl.len(), HEADER + 1 + PEER);
        assert_eq!(&pl[9..], &[1, 203, 0, 113, 5, 0x12, 0x34, 0xC0, 0xA8, 0x02, 0x01, 0x78, 0x56]);
        assert_eq!(read_peer_list(&pl), Some(vec![peer]));

        let s = scan_resp(4, "ABC234", &[7; LDN_INFO]);
        assert_eq!(s.len(), HEADER + CODE + LDN_INFO);
        assert_eq!(&s[8..16], b"ABC234\0\0");

        assert_eq!(stats_resp(2, "{}"), packet(STATS_RESP, 0, 2, b"{}"));
        assert_eq!(relay(UDP_RELAY, 8, 1, 0, b"abcd"), packet(UDP_RELAY, 0, 8, &[1, 0, b'a', b'b', b'c', b'd']));
    }
}
