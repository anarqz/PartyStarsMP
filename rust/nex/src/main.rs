// SPDX-License-Identifier: AGPL-3.0-only
//! The PartyStarsMP game server, `server` (`server.exe` on Windows): NobodyPlaysLonelyNow's server program as
//! PartyStarsMP. Its players' scores are in `records.db`, beside its `server.toml` (or `PARTYSTARSMP_RECORDS_DB`).

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let calls = partystarsmp_nex::Calls::for_command(&args);
    npln_server::run_nex_with(partystarsmp_nex::PRODUCT, partystarsmp_nex::game(), Box::new(calls)).await
}
