// SPDX-License-Identifier: AGPL-3.0-or-later
// The backup, export and delete commands follow FriendsOfDuty's fod-records.
//! The records, in SQLite (WAL). Written by a thread of their own, from what the lobby reports ([`Record`]), so a
//! datagram never waits for the disk.
//!
//! - `accounts(uid PK, name, first_seen, last_seen, rooms_joined, matches)`: each Infinity account that signed in, by
//!   its account id; `name` is its gamertag at its last sign-in. `rooms_joined` counts the rooms it was in (created or
//!   joined), `matches` its confirmed matches.
//! - `rooms(id PK, created_at, closed_at, host_uid, version, private, max_players, peak_players)`: each room. No room
//!   code and no address is stored. `host_uid` is empty (NULL) for a player who was not signed in (`--open`).
//! - `room_players(room_id, uid, slot, joined_at, left_at)`: who was in each room, and when.
//! - `matches(id PK, room_id, started_at, ended_at, players)`: confirmed matches: two signed-in members of a room
//!   relayed traffic both ways (see `lobby.rs`). `players`: how many took part.
//! - `match_players(match_id, uid)`: who took part.
//!
//! Times are unix seconds. A row whose end is NULL is open; at start, rows left open by a crash are closed.

use std::path::Path;
use std::sync::mpsc;
use std::thread::JoinHandle;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use tracing::error;

use crate::lobby::{Record, Start, Totals};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS accounts (
    uid TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    rooms_joined INTEGER NOT NULL DEFAULT 0,
    matches INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS accounts_name ON accounts (name COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS rooms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    closed_at INTEGER,
    host_uid TEXT,
    version TEXT NOT NULL,
    private INTEGER NOT NULL,
    max_players INTEGER NOT NULL,
    peak_players INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS room_players (
    room_id INTEGER NOT NULL,
    uid TEXT NOT NULL,
    slot INTEGER NOT NULL,
    joined_at INTEGER NOT NULL,
    left_at INTEGER
);
CREATE INDEX IF NOT EXISTS room_players_room ON room_players (room_id);
CREATE INDEX IF NOT EXISTS room_players_uid ON room_players (uid);
CREATE TABLE IF NOT EXISTS matches (
    id INTEGER PRIMARY KEY,
    room_id INTEGER NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at INTEGER,
    players INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS match_players (
    match_id INTEGER NOT NULL,
    uid TEXT NOT NULL,
    PRIMARY KEY (match_id, uid)
);
CREATE INDEX IF NOT EXISTS match_players_uid ON match_players (uid);
";

/// The records at `path` (made, with its folder, if missing), ready to write.
pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(dir);
    }
    let db = Connection::open(path)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "synchronous", "NORMAL")?;
    db.execute_batch(SCHEMA)?;
    Ok(db)
}

/// Read only, beside the writer (the portal's cards, export).
pub fn read(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(db)
}

/// Closes what a crash left open, at `unix`, and says where the lobby starts.
pub fn start(db: &Connection, unix: u64) -> rusqlite::Result<Start> {
    db.execute("UPDATE rooms SET closed_at = ?1 WHERE closed_at IS NULL", [unix])?;
    db.execute("UPDATE room_players SET left_at = ?1 WHERE left_at IS NULL", [unix])?;
    db.execute("UPDATE matches SET ended_at = ?1 WHERE ended_at IS NULL", [unix])?;
    let one = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).map(|n| n.max(0) as u64);
    let rooms_created = one("SELECT COUNT(*) FROM rooms")?;
    let player_sessions = one("SELECT COUNT(*) FROM room_players")?;
    let totals = Totals {
        first_started_at: Some(one("SELECT COALESCE(MIN(created_at), 0) FROM rooms")?).filter(|t| *t > 0).unwrap_or(unix),
        rooms_created,
        player_sessions,
        guest_joins: one("SELECT COUNT(*) FROM room_players WHERE slot > 0")?,
        matches: one("SELECT COUNT(*) FROM matches")?,
        peak_players: one("SELECT COALESCE(MAX(peak_players), 0) FROM rooms")?,
        last_activity_at: one("SELECT COALESCE(MAX(created_at), 0) FROM rooms")?,
        ..Totals::default()
    };
    Ok(Start {
        next_room: one("SELECT COALESCE(MAX(id), 0) FROM rooms")?
            .max(one("SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'rooms'")?)
            + 1,
        next_match: one("SELECT COALESCE(MAX(id), 0) FROM matches")? + 1,
        totals,
    })
}

/// Writes one record.
pub fn write(db: &Connection, r: &Record) -> rusqlite::Result<()> {
    match r {
        Record::Account { uid, name, at } => {
            db.execute(
                "INSERT INTO accounts (uid, name, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)
                 ON CONFLICT (uid) DO UPDATE SET name = excluded.name, last_seen = excluded.last_seen",
                params![uid, name, at],
            )?;
        }
        Record::RoomOpened { id, at, host, version, private, max_players } => {
            db.execute(
                "INSERT INTO rooms (id, created_at, host_uid, version, private, max_players, peak_players)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                params![id, at, host, version, private, max_players],
            )?;
        }
        Record::RoomPeak { id, peak } => {
            db.execute("UPDATE rooms SET peak_players = MAX(peak_players, ?2) WHERE id = ?1", params![id, peak])?;
        }
        Record::RoomClosed { id, at } => {
            db.execute("UPDATE rooms SET closed_at = ?2 WHERE id = ?1 AND closed_at IS NULL", params![id, at])?;
        }
        Record::Joined { room, uid, slot, at } => {
            db.execute(
                "INSERT INTO room_players (room_id, uid, slot, joined_at) VALUES (?1, ?2, ?3, ?4)",
                params![room, uid, slot, at],
            )?;
            db.execute(
                "UPDATE accounts SET rooms_joined = rooms_joined + 1, last_seen = MAX(last_seen, ?2) WHERE uid = ?1",
                params![uid, at],
            )?;
        }
        Record::Left { room, uid, at } => {
            db.execute(
                "UPDATE room_players SET left_at = ?3 WHERE room_id = ?1 AND uid = ?2 AND left_at IS NULL",
                params![room, uid, at],
            )?;
            db.execute("UPDATE accounts SET last_seen = MAX(last_seen, ?2) WHERE uid = ?1", params![uid, at])?;
        }
        Record::MatchStarted { id, room, at, players } => {
            db.execute(
                "INSERT INTO matches (id, room_id, started_at, players) VALUES (?1, ?2, ?3, ?4)",
                params![id, room, at, players.len()],
            )?;
            for uid in players {
                match_player(db, *id, uid)?;
            }
        }
        Record::MatchJoined { id, uid } => {
            if match_player(db, *id, uid)? {
                db.execute("UPDATE matches SET players = players + 1 WHERE id = ?1", [id])?;
            }
        }
        Record::MatchEnded { id, at } => {
            db.execute("UPDATE matches SET ended_at = ?2 WHERE id = ?1 AND ended_at IS NULL", params![id, at])?;
        }
    }
    Ok(())
}

/// Whether `uid` is new in match `id`.
fn match_player(db: &Connection, id: u64, uid: &str) -> rusqlite::Result<bool> {
    let added = db.execute("INSERT OR IGNORE INTO match_players (match_id, uid) VALUES (?1, ?2)", params![id, uid])?;
    if added > 0 {
        db.execute("UPDATE accounts SET matches = matches + 1 WHERE uid = ?1", [uid])?;
    }
    Ok(added > 0)
}

/// The thread that writes the records.
pub struct Writer {
    tx: mpsc::Sender<Record>,
    thread: JoinHandle<()>,
}

impl Writer {
    pub fn spawn(mut db: Connection) -> Writer {
        let (tx, rx) = mpsc::channel::<Record>();
        let thread = std::thread::Builder::new()
            .name("records".into())
            .spawn(move || {
                while let Ok(first) = rx.recv() {
                    // (what came meanwhile, in one transaction)
                    let mut batch = vec![first];
                    batch.extend(rx.try_iter().take(4096));
                    let done = db.transaction().and_then(|t| {
                        for r in &batch {
                            write(&t, r)?;
                        }
                        t.commit()
                    });
                    if let Err(e) = done {
                        error!("the records: {e}");
                    }
                }
            })
            .expect("a thread for the records");
        Writer { tx, thread }
    }

    pub fn sender(&self) -> mpsc::Sender<Record> {
        self.tx.clone()
    }

    /// Writes what is left, and stops: once every sender is gone.
    pub fn finish(self) {
        drop(self.tx);
        let _ = self.thread.join();
    }
}

/// The accounts whose gamertag is `name` (case aside), the last seen first.
fn uids_named(db: &Connection, name: &str) -> rusqlite::Result<Vec<String>> {
    let mut q = db.prepare("SELECT uid FROM accounts WHERE name = ?1 COLLATE NOCASE ORDER BY last_seen DESC")?;
    let uids = q.query_map([name], |r| r.get(0))?.collect();
    uids
}

/// A player's card for the portal: `{"name", "games", "matches", "firstSeen", "lastSeen"}` (times in unix ms), or
/// `None` for a gamertag nobody played as.
pub fn card(db: &Connection, name: &str) -> rusqlite::Result<Option<Value>> {
    db.query_row(
        "SELECT name, rooms_joined, matches, first_seen, last_seen FROM accounts WHERE name = ?1 COLLATE NOCASE
         ORDER BY last_seen DESC LIMIT 1",
        [name],
        |r| {
            Ok(json!({
                "name": r.get::<_, String>(0)?,
                "games": r.get::<_, i64>(1)?,
                "matches": r.get::<_, i64>(2)?,
                "firstSeen": r.get::<_, i64>(3)? * 1000,
                "lastSeen": r.get::<_, i64>(4)? * 1000,
            }))
        },
    )
    .optional()
}

/// Everything kept about the player named `name`, as JSON: `{"accounts": [...]}`, one per account that had it.
pub fn export(db: &Connection, name: &str) -> rusqlite::Result<Value> {
    let mut accounts = vec![];
    for uid in uids_named(db, name)? {
        let account = db.query_row(
            "SELECT uid, name, first_seen, last_seen, rooms_joined, matches FROM accounts WHERE uid = ?1",
            [&uid],
            |r| {
                Ok(json!({"uid": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "firstSeen": r.get::<_, i64>(2)?,
                    "lastSeen": r.get::<_, i64>(3)?, "roomsJoined": r.get::<_, i64>(4)?, "matches": r.get::<_, i64>(5)?}))
            },
        )?;
        let rows = |sql: &str, f: fn(&rusqlite::Row<'_>) -> rusqlite::Result<Value>| -> rusqlite::Result<Vec<Value>> {
            let mut q = db.prepare(sql)?;
            let all = q.query_map([&uid], f)?.collect();
            all
        };
        let rooms_hosted = rows(
            "SELECT id, created_at, closed_at, version, private, max_players, peak_players FROM rooms WHERE host_uid = ?1 ORDER BY id",
            |r| {
                Ok(json!({"room": r.get::<_, i64>(0)?, "createdAt": r.get::<_, i64>(1)?, "closedAt": r.get::<_, Option<i64>>(2)?,
                    "version": r.get::<_, String>(3)?, "private": r.get::<_, bool>(4)?, "maxPlayers": r.get::<_, i64>(5)?,
                    "peakPlayers": r.get::<_, i64>(6)?}))
            },
        )?;
        let rooms =
            rows("SELECT room_id, slot, joined_at, left_at FROM room_players WHERE uid = ?1 ORDER BY joined_at", |r| {
                Ok(json!({"room": r.get::<_, i64>(0)?, "slot": r.get::<_, i64>(1)?, "joinedAt": r.get::<_, i64>(2)?,
                    "leftAt": r.get::<_, Option<i64>>(3)?}))
            })?;
        let matches = rows(
            "SELECT m.id, m.room_id, m.started_at, m.ended_at, m.players FROM matches m
             JOIN match_players p ON p.match_id = m.id WHERE p.uid = ?1 ORDER BY m.id",
            |r| {
                Ok(json!({"match": r.get::<_, i64>(0)?, "room": r.get::<_, i64>(1)?, "startedAt": r.get::<_, i64>(2)?,
                    "endedAt": r.get::<_, Option<i64>>(3)?, "players": r.get::<_, i64>(4)?}))
            },
        )?;
        accounts.push(json!({"account": account, "roomsHosted": rooms_hosted, "rooms": rooms, "matches": matches}));
    }
    Ok(json!({"name": name, "accounts": accounts}))
}

/// Removes the player named `name`: their account rows, the rooms and matches they were in (the rooms they hosted
/// stay, without them). How many accounts.
pub fn delete(db: &mut Connection, name: &str) -> rusqlite::Result<usize> {
    let uids = uids_named(db, name)?;
    let t = db.transaction()?;
    for uid in &uids {
        t.execute("DELETE FROM room_players WHERE uid = ?1", [uid])?;
        t.execute("DELETE FROM match_players WHERE uid = ?1", [uid])?;
        t.execute("UPDATE rooms SET host_uid = NULL WHERE host_uid = ?1", [uid])?;
        t.execute("DELETE FROM accounts WHERE uid = ?1", [uid])?;
    }
    t.commit()?;
    Ok(uids.len())
}

/// A copy of the records at `to`, made with SQLite's online backup: also while the server runs.
pub fn backup(db: &Path, to: &Path) -> rusqlite::Result<()> {
    let from = read(db)?;
    from.backup(rusqlite::DatabaseName::Main, to, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub struct TempDb(pub std::path::PathBuf);

    impl TempDb {
        pub fn new(name: &str) -> TempDb {
            let file = std::env::temp_dir().join(format!("partystarsmp-{name}-{}.db", std::process::id()));
            let t = TempDb(file);
            t.clean();
            t
        }
        fn clean(&self) {
            for end in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{end}", self.0.display()));
            }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            self.clean();
        }
    }

    fn played(db: &Connection) {
        let rs = [
            Record::Account { uid: "u-ann".into(), name: "Ann".into(), at: 100 },
            Record::Account { uid: "u-bee".into(), name: "Bee".into(), at: 101 },
            Record::RoomOpened {
                id: 1,
                at: 102,
                host: Some("u-ann".into()),
                version: "v1".into(),
                private: false,
                max_players: 4,
            },
            Record::Joined { room: 1, uid: "u-ann".into(), slot: 0, at: 102 },
            Record::Joined { room: 1, uid: "u-bee".into(), slot: 1, at: 103 },
            Record::RoomPeak { id: 1, peak: 2 },
            Record::MatchStarted { id: 1, room: 1, at: 110, players: vec!["u-ann".into(), "u-bee".into()] },
            Record::MatchJoined { id: 1, uid: "u-bee".into() },
            Record::Account { uid: "u-bee".into(), name: "Bea".into(), at: 120 },
        ];
        for r in &rs {
            write(db, r).unwrap();
        }
    }

    #[test]
    fn what_is_kept() {
        let file = TempDb::new("kept");
        let db = open(&file.0).unwrap();
        played(&db);
        let row = db
            .query_row(
                "SELECT name, first_seen, last_seen, rooms_joined, matches FROM accounts WHERE uid = 'u-bee'",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(row, ("Bea".into(), 101, 120, 1, 1), "renamed; one match, counted once");
        let players: i64 = db.query_row("SELECT players FROM matches WHERE id = 1", [], |r| r.get(0)).unwrap();
        assert_eq!(players, 2);
        let s = start(&db, 200).unwrap();
        assert_eq!((s.next_room, s.next_match, s.totals.rooms_created, s.totals.matches), (2, 2, 1, 1));
        let open_rows: i64 = db
            .query_row("SELECT (SELECT COUNT(*) FROM rooms WHERE closed_at IS NULL) + (SELECT COUNT(*) FROM matches WHERE ended_at IS NULL)", [], |r| r.get(0))
            .unwrap();
        assert_eq!(open_rows, 0, "what a crash left open is closed at start");
        let card = card(&db, "bea").unwrap().unwrap();
        assert_eq!(card, json!({"name": "Bea", "games": 1, "matches": 1, "firstSeen": 101_000, "lastSeen": 120_000}));
        assert_eq!(super::card(&db, "Bee").unwrap(), None, "an old gamertag");
    }

    #[test]
    fn export_backup_and_delete() {
        let file = TempDb::new("export");
        let copy = TempDb::new("export-copy");
        let mut db = open(&file.0).unwrap();
        played(&db);
        let e = export(&db, "ANN").unwrap();
        assert_eq!(e["accounts"][0]["account"]["uid"], "u-ann");
        assert_eq!(e["accounts"][0]["roomsHosted"].as_array().unwrap().len(), 1);
        assert_eq!(e["accounts"][0]["matches"][0]["players"], 2);
        backup(&file.0, &copy.0).unwrap();
        let c = read(&copy.0).unwrap();
        assert_eq!(c.query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
        assert_eq!(delete(&mut db, "Ann").unwrap(), 1);
        assert_eq!(export(&db, "Ann").unwrap()["accounts"], json!([]));
        let left: (i64, i64, Option<String>) = db
            .query_row(
                "SELECT (SELECT COUNT(*) FROM room_players), (SELECT COUNT(*) FROM match_players), (SELECT host_uid FROM rooms)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(left, (1, 1, None), "only Bea's rows");
    }

    #[test]
    fn the_writer_writes_everything_before_it_stops() {
        let file = TempDb::new("writer");
        let w = Writer::spawn(open(&file.0).unwrap());
        let tx = w.sender();
        for i in 0..500 {
            tx.send(Record::Account { uid: format!("u{i}"), name: format!("P{i}"), at: i }).unwrap();
        }
        drop(tx);
        w.finish();
        let n: i64 = read(&file.0).unwrap().query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 500);
    }
}
