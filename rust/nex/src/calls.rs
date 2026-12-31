// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of this game that the NEX library leaves to it: its settings, storage (DataStore) and rankings.
//!
//! What the game expects here was worked out by OpenPak (https://github.com/openpak/switch-nex, AGPL-3.0-only, commit
//! b8f3504): this is a Rust port of the parts of its `protocols/utility.go`, `datastore.go`, `ranking.go` and `mk8d.go`
//! this game uses, changed in 2026. Theirs keeps scores in Postgres; this one in SQLite ([`crate::records`]).

use std::path::{Path, PathBuf};

use nex::rmc::Error;
use nex::service::{Context, Outcome};
use nex::stream::{Malformed, Reader, Writer};
use nex::types::DateTime;

use crate::records::{Query, Records, Row, Score, Whom};

const UTILITY: u16 = 0x6e;
const RANKING: u16 = 0x70;
const DATA_STORE: u16 = 0x73;

/// DataStore's "there is no such object": the game then goes on without one.
const NO_SUCH_OBJECT: Error = Error(0x8069_0004);

/// The game's settings, as it has them built in. It gives up on an empty list, and stops when one is missing.
/// 0: the delay (ms) above which a player is dropped after 4 s; 1 to 3: below which its icon shows 1, 2 and 3 bars;
/// 4: how many seconds a player who comes back waits for the host; 5: whether players may come back.
const SETTINGS: [(u16, u32); 6] = [(0, 1000), (1, 1000), (2, 500), (3, 250), (4, 20), (5, 1)];

/// The most players one call may ask about.
const MAX_ASKED: usize = 300;
/// The most groups a score may be in.
const MAX_GROUPS: usize = 16;

/// See the module's notes.
#[derive(Default)]
pub struct Calls {
    /// None: the file could not be opened. Boards are then empty.
    records: Option<Records>,
}

impl Calls {
    pub fn new(records: Records) -> Self {
        Self { records: Some(records) }
    }

    /// With the scores of `server <args>`. A file that cannot be opened is said on stderr, and the server runs without.
    pub fn for_command(args: &[String]) -> Self {
        let program = std::env::current_exe().ok();
        let env = |k: &str| std::env::var(k).ok();
        let Some(file) = file_for(args, env, program.as_deref().and_then(Path::parent)) else { return Self::default() };
        if let Some(folder) = file.parent().filter(|f| !f.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(folder);
        }
        match Records::open(&file) {
            Ok(records) => {
                eprintln!("players' scores: {}", file.display());
                Self::new(records)
            }
            Err(e) => {
                eprintln!("ERROR players' scores are not kept: {} cannot be opened ({e})", file.display());
                Self::default()
            }
        }
    }

    fn storage(&self, method: u32) -> Outcome {
        match method {
            8 => Outcome::Error(NO_SUCH_OBJECT), // GetMeta
            // PostMetaBinary: the id of an object nobody will find again. An empty answer is too short for the game.
            21 => reply(|w| w.u64(DateTime::unix_now() << 20 | u64::from(rand_bits()))),
            _ => reply(|w| w.u32(0)), // an empty list
        }
    }

    fn rankings(&self, pid: u64, method: u32, body: &[u8]) -> Option<Outcome> {
        let answer = match method {
            1 => self.upload(pid, body),
            9 | 12 | 13 => Query::read(method, pid, body).map(|q| self.board(&q)),
            _ => return None,
        };
        Some(answer.unwrap_or_else(|Malformed| {
            tracing::warn!(pid, method, len = body.len(), "a ranking call that cannot be read");
            Outcome::Error(Error::INVALID_ARGUMENT)
        }))
    }

    /// UploadScore.
    fn upload(&self, pid: u64, body: &[u8]) -> Result<Outcome, Malformed> {
        let score = Score::read(body)?;
        tracing::info!(pid, category = score.category, score = score.score, "score");
        if let Some(Err(e)) = self.records.as_ref().map(|r| r.keep(pid, &score, DateTime::unix_now())) {
            tracing::error!("a score is not kept: {e}");
        }
        Ok(reply(|w| w.bool(true)))
    }

    /// GetRanking, GetRankingByPIDList, GetRankingByUniqueIDList. The game takes an empty board, but no error.
    fn board(&self, q: &Query) -> Outcome {
        let (rows, total) = self.records.as_ref().map_or(Ok(Default::default()), |r| r.board(q)).unwrap_or_else(|e| {
            tracing::error!("a board cannot be read: {e}");
            Default::default()
        });
        reply(|w| {
            w.structure(0, |w| {
                w.list(&rows, |w, row| w.structure(0, |w| row.write(w, q.category)));
                w.u32(total);
                w.u64(DateTime::now().0); // since when the board counts
            })
        })
    }
}

impl nex::Extension for Calls {
    fn call(&self, cx: &Context, protocol: u16, method: u32, body: &[u8]) -> Option<Outcome> {
        match protocol {
            // GetIntegerSettings; of any index but 0 there are none
            UTILITY if method == 7 && body == [0; 4] => Some(reply(|w| {
                w.list(&SETTINGS, |w, (key, value)| {
                    w.u16(*key);
                    w.u32(*value);
                })
            })),
            DATA_STORE => {
                tracing::info!(pid = cx.pid, method, len = body.len(), "storage asked: there is none");
                Some(self.storage(method))
            }
            RANKING => self.rankings(cx.pid, method, body),
            _ => None,
        }
    }
}

fn reply(write: impl FnOnce(&mut Writer)) -> Outcome {
    let mut w = Writer::new();
    write(&mut w);
    Outcome::Reply(w.finish())
}

/// Twenty bits that differ from call to call.
fn rand_bits() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u32 & 0xf_ffff
}

impl Score {
    /// RankingScoreData, then the player's unique id.
    fn read(body: &[u8]) -> Result<Self, Malformed> {
        let r = &mut Reader::new(body);
        let (_, mut s) = r.structure()?;
        let (category, score) = (s.u32()?, s.u32()?);
        let (order, update) = (s.u8()?, s.u8()?);
        let groups = s.list(|r| r.u8())?;
        if order > 1 || update > 1 || groups.len() > MAX_GROUPS {
            return Err(Malformed);
        }
        let param = s.u64()?;
        Ok(Self { category, score, descending: order == 1, replace: update == 1, groups, param, unique_id: r.u64()? })
    }
}

impl Row {
    /// RankingRankData.
    fn write(&self, w: &mut Writer, category: u32) {
        w.u64(self.pid);
        w.u64(self.unique_id);
        w.u32(self.rank);
        w.u32(category);
        w.u32(self.score);
        w.list(&self.groups, |w, g| w.u8(*g));
        w.u64(self.param);
        w.buffer(&[]); // what its game shows it with: the library has it, and shows it to friends and in rooms only
    }
}

impl Query {
    fn read(method: u32, pid: u64, body: &[u8]) -> Result<Self, Malformed> {
        let r = &mut Reader::new(body);
        let asked = if method == 9 { Vec::new() } else { r.list(|r| r.u64())? };
        if asked.len() > MAX_ASKED {
            return Err(Malformed);
        }
        let (mode, category) = (r.u8()?, r.u32()?);
        let (_, mut order) = r.structure()?;
        let ties_differ = order.u8()? == 1;
        let (group, number) = (order.u8()?, order.u8()?);
        order.u8()?; // of what time: boards here never start again
        let (offset, length) = (order.u32()?, order.u8()?);
        let whom = match method {
            12 => Whom::Players(asked),
            13 => Whom::UniqueIds(asked),
            _ => {
                r.u64()?; // the unique id
                let of = Some(r.u64()?).filter(|p| *p != 0).unwrap_or(pid);
                match mode {
                    0 => Whom::Everybody,
                    1 => Whom::Around(of),
                    // Friends (2 and 3) are not known here yet: a player among friends sees itself.
                    2..=4 => Whom::Players(vec![of]),
                    _ => return Err(Malformed),
                }
            }
        };
        let group = (group != 0xff).then_some((group, number));
        Ok(Self { category, whom, group, ties_differ, offset, length })
    }
}

/// Where `server <args>` keeps the scores: `PARTYSTARSMP_RECORDS_DB` when set, else `records.db` beside the
/// `server.toml` of `server nex [config]`, or in the data folder (`--data`, `PARTYSTARSMP_DATA`, else
/// `partystarsmp-data` beside the program) of `server host` and of no arguments. None: a command without players.
fn file_for(args: &[String], env: impl Fn(&str) -> Option<String>, program: Option<&Path>) -> Option<PathBuf> {
    let var = |k: &str| env(&crate::PRODUCT.env(k)).filter(|v| !v.trim().is_empty()).map(PathBuf::from);
    let command = args.first().map(String::as_str);
    if !matches!(command, None | Some("host" | "nex")) || args.iter().any(|a| a == "--help" || a == "-h") {
        return None;
    }
    if let Some(file) = var("RECORDS_DB") {
        return Some(file);
    }
    let folder = if command == Some("nex") {
        Path::new(args.get(1).map_or("config/server.toml", String::as_str)).parent()?.to_owned()
    } else {
        let flag = args.iter().position(|a| a == "--data").and_then(|i| args.get(i + 1)).map(PathBuf::from);
        flag.or_else(|| var("DATA")).or_else(|| Some(program?.join(format!("{}-data", crate::PRODUCT.id))))?
    };
    Some(folder.join("records.db"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nex::Extension;

    fn ask(calls: &Calls, pid: u64, protocol: u16, method: u32, body: &[u8]) -> Option<Outcome> {
        calls.call(&Context { pid, room: None }, protocol, method, body)
    }

    fn score(category: u32, score: u32, order: u8, update: u8) -> Vec<u8> {
        let mut w = Writer::new();
        w.structure(0, |w| {
            w.u32(category);
            w.u32(score);
            w.u8(order);
            w.u8(update);
            w.list(&[3u8, 4], |w, g| w.u8(*g));
            w.u64(77);
        });
        w.u64(0);
        w.finish()
    }

    fn get_ranking(mode: u8, category: u32) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(mode);
        w.u32(category);
        w.structure(0, |w| {
            for b in [0, 0xff, 0, 2] {
                w.u8(b);
            }
            w.u32(0);
            w.u8(10);
        });
        w.u64(0);
        w.u64(0);
        w.finish()
    }

    /// The players, ranks and scores of a RankingResult, and its total.
    fn read(answer: Option<Outcome>) -> (Vec<(u64, u32, u32)>, u32) {
        let Some(Outcome::Reply(body)) = answer else { panic!("{answer:?}") };
        let (_, mut r) = Reader::new(&body).structure().unwrap();
        let rows = r.list(|r| {
            let (_, mut r) = r.structure()?;
            let (pid, _, rank, _, score) = (r.u64()?, r.u64()?, r.u32()?, r.u32()?, r.u32()?);
            assert_eq!((r.list(|r| r.u8())?, r.u64()?, r.buffer()?), (vec![3, 4], 77, &[][..]));
            assert!(r.is_empty());
            Ok((pid, rank, score))
        });
        (rows.unwrap(), r.u32().unwrap())
    }

    #[test]
    fn the_game_gets_its_six_settings() {
        let calls = Calls::default();
        let Some(Outcome::Reply(body)) = ask(&calls, 1, UTILITY, 7, &[0; 4]) else { panic!() };
        let read = Reader::new(&body).list(|r| Ok((r.u16()?, r.u32()?))).unwrap();
        assert_eq!((read.as_slice(), body.len()), (&SETTINGS[..], 4 + 6 * 6));
        assert_eq!(ask(&calls, 1, UTILITY, 7, &[1, 0, 0, 0]), None, "no others");
        assert_eq!(ask(&calls, 1, UTILITY, 8, &[0; 4]), None);
    }

    #[test]
    fn there_is_nothing_in_storage() {
        let calls = Calls::default();
        assert_eq!(ask(&calls, 1, DATA_STORE, 8, &[]), Some(Outcome::Error(NO_SUCH_OBJECT)));
        assert_eq!(ask(&calls, 1, DATA_STORE, 12, &[]), Some(Outcome::Reply(vec![0; 4])));
        let id = |a| matches!(a, Some(Outcome::Reply(id)) if id.len() == 8).then_some(()).unwrap();
        id(ask(&calls, 1, DATA_STORE, 21, &[]));
    }

    #[test]
    fn a_score_goes_on_its_board() {
        let calls = Calls::new(Records::in_memory().unwrap());
        for (pid, n) in [(1, 50), (2, 90), (1, 40), (3, 90)] {
            assert_eq!(ask(&calls, pid, RANKING, 1, &score(5, n, 1, 0)), Some(Outcome::Reply(vec![1])));
        }
        let all = ask(&calls, 1, RANKING, 9, &get_ranking(0, 5));
        assert_eq!(read(all), (vec![(2, 1, 90), (3, 1, 90), (1, 3, 50)], 3));
        assert_eq!(read(ask(&calls, 1, RANKING, 9, &get_ranking(4, 5))), (vec![(1, 3, 50)], 3), "its own");
        assert_eq!(read(ask(&calls, 1, RANKING, 9, &get_ranking(0, 6))), (vec![], 0), "another board");
        assert_eq!(read(ask(&Calls::default(), 1, RANKING, 9, &get_ranking(0, 5))), (vec![], 0), "no file");

        let mut by_id = Writer::new();
        by_id.list(&[3u64, 9], |w, p| w.u64(*p));
        by_id.bytes(&get_ranking(0, 5));
        assert_eq!(read(ask(&calls, 1, RANKING, 12, &by_id.finish())), (vec![(3, 1, 90)], 3));
    }

    #[test]
    fn what_cannot_be_read_is_refused() {
        let calls = Calls::new(Records::in_memory().unwrap());
        let refused = Some(Outcome::Error(Error::INVALID_ARGUMENT));
        for body in [&score(5, 1, 2, 0)[..], &score(5, 1, 0, 9), &score(5, 1, 0, 0)[..9], &[]] {
            assert_eq!(ask(&calls, 1, RANKING, 1, body), refused);
        }
        assert_eq!(ask(&calls, 1, RANKING, 9, &get_ranking(9, 5)), refused);
        assert_eq!(ask(&calls, 1, RANKING, 99, &[]), None, "the library says it has no such call");
    }

    #[test]
    fn the_file_is_beside_the_settings() {
        let file = |args: &[&str], set: Option<(&'static str, &'static str)>| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            file_for(&args, |k| set.filter(|s| s.0 == k).map(|s| s.1.to_owned()), Some(Path::new("bin")))
        };
        let path = |p: &str| Some(PathBuf::from(p));
        assert_eq!(file(&["nex", "etc/server.toml"], None), path("etc/records.db"));
        assert_eq!(file(&["nex"], Some(("PARTYSTARSMP_RECORDS_DB", "x.db"))), path("x.db"));
        assert_eq!(file(&[], None), path("bin/partystarsmp-data/records.db"));
        assert_eq!(file(&["host", "--data", "d"], None), path("d/records.db"));
        assert_eq!(file(&["host"], Some(("PARTYSTARSMP_DATA", "e"))), path("e/records.db"));
        assert_eq!((file(&["seat"], None), file(&["host", "--help"], None)), (None, None));
    }
}
