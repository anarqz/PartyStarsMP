// SPDX-License-Identifier: AGPL-3.0-only
//! Every player's best scores, in a SQLite file of this server's own (`records.db`).
//!
//! A game says its own scores, and nothing here can check them. What it may do is bounded: one score for each board,
//! and [`MAX_BOARDS`] boards for each player.

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};

/// The most boards one player may have a score on.
pub const MAX_BOARDS: u32 = 256;
/// Only so much of a board can be read.
const MAX_OFFSET: u32 = 1000;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS boards (
    category   INTEGER NOT NULL PRIMARY KEY,
    descending INTEGER NOT NULL             -- 1: the highest score is the best; as its first score said
);
CREATE TABLE IF NOT EXISTS scores (
    category  INTEGER NOT NULL,
    pid       INTEGER NOT NULL,             -- the player, the same 64 bits with a sign
    unique_id INTEGER NOT NULL,             -- what else the game names it by, the same way
    score     INTEGER NOT NULL,
    groups    BLOB    NOT NULL,
    param     INTEGER NOT NULL,             -- the game's own
    updated   INTEGER NOT NULL,             -- seconds since 1970
    PRIMARY KEY (category, pid)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS scores_by_player ON scores (pid);
PRAGMA user_version = 1;";

/// A score a player's game uploads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Score {
    pub category: u32,
    pub score: u32,
    /// The highest is the best.
    pub descending: bool,
    /// It counts even when it is worse than the player's last.
    pub replace: bool,
    pub groups: Vec<u8>,
    pub param: u64,
    pub unique_id: u64,
}

/// A part of a board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub category: u32,
    pub whom: Whom,
    /// Only scores whose group number `.0` is `.1`.
    pub group: Option<(u8, u8)>,
    /// Equal scores have different ranks (1, 2, 3), not the same one (1, 1, 3).
    pub ties_differ: bool,
    pub offset: u32,
    /// 0: twenty.
    pub length: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Whom {
    Everybody,
    /// Those just before and after this player.
    Around(u64),
    Players(Vec<u64>),
    UniqueIds(Vec<u64>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub pid: u64,
    pub unique_id: u64,
    pub rank: u32,
    pub score: u32,
    pub groups: Vec<u8>,
    pub param: u64,
}

pub struct Records(Mutex<Connection>);

impl Records {
    pub fn open(file: &Path) -> rusqlite::Result<Self> {
        Self::with(Connection::open(file)?)
    }

    pub fn in_memory() -> rusqlite::Result<Self> {
        Self::with(Connection::open_in_memory()?)
    }

    fn with(db: Connection) -> rusqlite::Result<Self> {
        db.execute_batch(SCHEMA)?;
        Ok(Self(Mutex::new(db)))
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps `s`, said at `now`, if it is better than the player's last on that board. Whether it did.
    pub fn keep(&self, pid: u64, s: &Score, now: u64) -> rusqlite::Result<bool> {
        let (mut db, pid) = (self.db(), pid as i64);
        let tx = db.transaction()?;
        tx.execute("INSERT OR IGNORE INTO boards VALUES (?1, ?2)", params![s.category, s.descending])?;
        let descending: bool =
            tx.query_row("SELECT descending FROM boards WHERE category = ?1", [s.category], |r| r.get(0))?;
        let last: Option<u32> = tx
            .query_row("SELECT score FROM scores WHERE category = ?1 AND pid = ?2", params![s.category, pid], |r| r.get(0))
            .optional()?;
        let kept = match last {
            Some(last) => s.replace || if descending { s.score > last } else { s.score < last },
            None => tx.query_row("SELECT COUNT(*) FROM scores WHERE pid = ?1", [pid], |r| r.get::<_, u32>(0))? < MAX_BOARDS,
        };
        if !kept {
            return Ok(false); // the board too, if this made it
        }
        tx.execute(
            "INSERT OR REPLACE INTO scores VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![s.category, pid, s.unique_id as i64, s.score, s.groups, s.param as i64, now as i64],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// The rows `q` asks for, best first, and how many the whole board has.
    pub fn board(&self, q: &Query) -> rusqlite::Result<(Vec<Row>, u32)> {
        let db = self.db();
        let descending: Option<bool> =
            db.query_row("SELECT descending FROM boards WHERE category = ?1", [q.category], |r| r.get(0)).optional()?;
        let Some(descending) = descending else { return Ok(Default::default()) };
        let order = if descending { "score DESC" } else { "score ASC" };
        // `place` is each player's own; players with the same score may share a rank.
        let place = format!("ROW_NUMBER() OVER (ORDER BY {order}, updated, pid)");
        let rank = if q.ties_differ { place.clone() } else { format!("RANK() OVER (ORDER BY {order})") };
        let board = format!(
            "WITH board AS (
                SELECT pid, unique_id, score, groups, param, {place} AS place, {rank} AS rank
                FROM scores
                WHERE category = ?1 AND (?2 IS NULL OR (length(groups) > ?2 AND substr(groups, ?2 + 1, 1) = ?3)))"
        );
        let mut given: Vec<Value> = vec![
            i64::from(q.category).into(),
            q.group.map(|(at, _)| i64::from(at)).into(),
            q.group.map(|(_, number)| vec![number]).into(),
        ];
        let total: u32 = db.query_row(&format!("{board} SELECT COUNT(*) FROM board"), params_from_iter(&given), |r| r.get(0))?;

        let length = if q.length == 0 { 20 } else { u32::from(q.length) };
        let (only, offset) = match &q.whom {
            Whom::Everybody if q.offset >= MAX_OFFSET => return Ok((Vec::new(), total)),
            Whom::Everybody => (String::new(), q.offset),
            Whom::Around(pid) => {
                let mut given = given.clone();
                given.push((*pid as i64).into());
                let place: Option<u32> = db
                    .query_row(&format!("{board} SELECT place FROM board WHERE pid = ?4"), params_from_iter(&given), |r| r.get(0))
                    .optional()?;
                let Some(place) = place else { return Ok((Vec::new(), total)) };
                (String::new(), (place - 1).saturating_sub(length / 2).min(total.saturating_sub(length)))
            }
            Whom::Players(ids) | Whom::UniqueIds(ids) => {
                let column = if matches!(q.whom, Whom::Players(_)) { "pid" } else { "unique_id" };
                let marks: Vec<String> = (0..ids.len()).map(|i| format!("?{}", i + 4)).collect();
                given.extend(ids.iter().map(|id| Value::from(*id as i64)));
                (format!("WHERE {column} IN ({})", marks.join(",")), 0)
            }
        };
        let sql = format!(
            "{board} SELECT pid, unique_id, rank, score, groups, param FROM board {only} ORDER BY place LIMIT {length} OFFSET {offset}"
        );
        let rows = db
            .prepare_cached(&sql)?
            .query_map(params_from_iter(&given), |r| {
                Ok(Row {
                    pid: r.get::<_, i64>(0)? as u64,
                    unique_id: r.get::<_, i64>(1)? as u64,
                    rank: r.get(2)?,
                    score: r.get(3)?,
                    groups: r.get(4)?,
                    param: r.get::<_, i64>(5)? as u64,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok((rows, total))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(category: u32, score: u32) -> Score {
        Score { category, score, descending: false, replace: false, groups: vec![1, 2], param: u64::MAX, unique_id: 0 }
    }

    fn whole(category: u32) -> Query {
        Query { category, whom: Whom::Everybody, group: None, ties_differ: false, offset: 0, length: 0 }
    }

    fn seen(r: &Records, q: &Query) -> (Vec<(u64, u32)>, u32) {
        let (rows, total) = r.board(q).unwrap();
        (rows.into_iter().map(|r| (r.pid, r.rank)).collect(), total)
    }

    #[test]
    fn only_a_better_score_is_kept() {
        let r = Records::in_memory().unwrap();
        let low = u64::MAX; // a player's id takes all 64 bits
        assert!(r.keep(low, &score(1, 100), 1).unwrap());
        assert!(!r.keep(low, &score(1, 100), 2).unwrap() && !r.keep(low, &score(1, 101), 2).unwrap());
        assert!(r.keep(low, &score(1, 99), 3).unwrap());
        assert!(r.keep(low, &Score { replace: true, ..score(1, 500) }, 4).unwrap());
        // The board goes on as its first score said, whatever a later one says.
        assert!(!r.keep(low, &Score { descending: true, ..score(1, 900) }, 5).unwrap());
        let (rows, total) = r.board(&whole(1)).unwrap();
        let row = Row { pid: low, unique_id: 0, rank: 1, score: 500, groups: vec![1, 2], param: u64::MAX };
        assert_eq!((rows, total), (vec![row], 1));
    }

    #[test]
    fn parts_of_a_board() {
        let r = Records::in_memory().unwrap();
        for (pid, n) in [(1, 10), (2, 20), (3, 20), (4, 40), (5, 50)] {
            r.keep(pid, &Score { groups: vec![0, (pid % 2) as u8], unique_id: pid + 100, ..score(1, n) }, pid).unwrap();
        }
        let q = whole(1);
        assert_eq!(seen(&r, &q), (vec![(1, 1), (2, 2), (3, 2), (4, 4), (5, 5)], 5));
        assert_eq!(seen(&r, &Query { ties_differ: true, length: 3, ..q.clone() }).0, [(1, 1), (2, 2), (3, 3)]);
        assert_eq!(seen(&r, &Query { offset: 3, ..q.clone() }), (vec![(4, 4), (5, 5)], 5));
        assert_eq!(seen(&r, &Query { offset: u32::MAX, ..q.clone() }), (vec![], 5));
        let around = |pid| seen(&r, &Query { whom: Whom::Around(pid), length: 3, ..q.clone() }).0;
        assert_eq!(around(1), [(1, 1), (2, 2), (3, 2)]);
        assert_eq!(around(4), [(3, 2), (4, 4), (5, 5)]);
        assert_eq!(around(5), [(3, 2), (4, 4), (5, 5)]);
        assert!(around(9).is_empty());
        assert_eq!(seen(&r, &Query { whom: Whom::Players(vec![5, 2, 9]), ..q.clone() }), (vec![(2, 2), (5, 5)], 5));
        assert_eq!(seen(&r, &Query { whom: Whom::UniqueIds(vec![104]), ..q.clone() }).0, [(4, 4)]);
        assert_eq!(seen(&r, &Query { whom: Whom::Players(vec![]), ..q.clone() }).0, []);
        assert_eq!(seen(&r, &Query { group: Some((1, 1)), ..q.clone() }), (vec![(1, 1), (3, 2), (5, 3)], 3));
        assert_eq!(seen(&r, &Query { group: Some((7, 1)), ..q }), (vec![], 0));
    }

    #[test]
    fn a_player_fills_only_so_many_boards() {
        let r = Records::in_memory().unwrap();
        for category in 0..MAX_BOARDS {
            assert!(r.keep(1, &score(category, 5), 1).unwrap());
        }
        assert!(!r.keep(1, &score(MAX_BOARDS, 5), 1).unwrap());
        assert!(r.keep(1, &score(0, 4), 1).unwrap() && r.keep(2, &score(MAX_BOARDS, 5), 1).unwrap());
    }

    #[test]
    fn scores_are_there_after_a_restart() {
        let file = std::env::temp_dir().join(format!("partystarsmp-records-{}.db", std::process::id()));
        Records::open(&file).unwrap().keep(1, &score(1, 7), 1).unwrap();
        assert_eq!(seen(&Records::open(&file).unwrap(), &whole(1)), (vec![(1, 1)], 1));
        std::fs::remove_file(&file).unwrap();
    }
}
