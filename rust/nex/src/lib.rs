// SPDX-License-Identifier: AGPL-3.0-only
//! PartyStarsMP on NobodyPlaysLonelyNow's server: its names ([`PRODUCT`]), what the game signs in with ([`game`]), and the
//! calls only this game needs answered ([`Calls`]). Accounts, rooms, room codes, NAT traversal and the relay are the
//! library's.

mod calls;
pub mod records;

pub use calls::Calls;
use npln_server::{MatchmakeSession, NexGame};

/// Seat tickets start with `psm1.`, the server reads `PARTYSTARSMP_*` and keeps its files in `partystarsmp-data`.
pub const PRODUCT: product::Product = product::Product {
    name: "PartyStarsMP",
    id: "partystarsmp",
    game: "partystarsmp",
    ticket_prefix: "psm1",
    env_prefix: "PARTYSTARSMP",
    version: env!("CARGO_PKG_VERSION"),
};

/// What the game (1.1.1) signs in and relays with. These identify the game; they are no secret.
pub const ACCESS_KEY: &str = "e915510f";
pub const GAME_SERVER: u32 = 0x28AB_AA00;

/// The game, for the server program.
pub fn game() -> NexGame {
    NexGame {
        access_key: ACCESS_KEY,
        game_server: GAME_SERVER,
        // Every search's mode and attributes, until the numbers of the game's modes are confirmed.
        watch: Some(Box::new(|name, _id, want| {
            eprintln!("search: {name} game_mode {:#x} attribs {:?}", want.game_mode, want.attribs);
        })),
        kind: |_: &MatchmakeSession| "party",
        rooms: None,
        // Not seen yet what the game uploads to show its player with: kept as it comes.
        common_data: None,
        spoof_kick_default: false,
    }
}
