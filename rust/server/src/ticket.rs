// SPDX-License-Identifier: AGPL-3.0-or-later
// Copied from OpenSmashMP's rust/lobby/src/ticket.rs (GPL-3.0-or-later), by its authors; the format is the same.
//! Lobby tickets: who a player is, signed with a secret only this server holds. It issues them itself, for an Infinity
//! identity token (`signin.rs`), and reads them in AUTH.
//!
//! `<account id>|<name>|<expiry, unix seconds>[|<issued>[|...]].<HMAC-SHA256 of all before the last '.', lower-case hex>`
//!
//! An AUTH is not encrypted, so whoever can read a player's traffic can use their ticket until it expires: they are
//! signed for minutes, with a secret used for nothing else. The whole ticket is printable ASCII.

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Bytes at most.
pub const MAX: usize = 319;
/// The shortest secret taken, in bytes.
pub const SECRET_MIN: usize = 16;

pub const NONE: &str = "not signed in";
pub const BAD: &str = "the sign-in is not valid here";
pub const OLD: &str = "the sign-in has expired";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Player {
    pub account: String,
    pub name: String,
    /// Unix seconds.
    pub expires: u64,
}

fn mac(secret: &[u8], body: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes a key of any length");
    mac.update(body);
    mac
}

fn unhex(text: &[u8]) -> Option<[u8; 32]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let text: &[u8; 64] = text.try_into().ok()?;
    let mut out = [0; 32];
    for (byte, pair) in out.iter_mut().zip(text.chunks(2)) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

/// `body` (the ticket up to its last '.') signed.
pub fn sign(secret: &[u8], body: &str) -> String {
    let signature = mac(secret, body.as_bytes()).finalize().into_bytes();
    let hex: String = signature.iter().map(|b| format!("{b:02x}")).collect();
    format!("{body}.{hex}")
}

/// Whose ticket it is, or why not. `now`: unix seconds.
pub fn check(secret: &[u8], ticket: Option<&[u8]>, now: u64) -> Result<Player, &'static str> {
    let ticket = ticket.filter(|t| !t.is_empty()).ok_or(NONE)?;
    if ticket.len() > MAX {
        return Err(BAD);
    }
    let dot = ticket.iter().rposition(|b| *b == b'.').ok_or(BAD)?;
    let (body, signature) = (&ticket[..dot], unhex(&ticket[dot + 1..]).ok_or(BAD)?);
    mac(secret, body).verify_slice(&signature).map_err(|_| BAD)?;
    let body = std::str::from_utf8(body).map_err(|_| BAD)?;
    let mut parts = body.split('|');
    let (Some(account), Some(name), Some(expiry)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(BAD);
    };
    let id = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    if !(1..=64).contains(&account.len())
        || !account.chars().all(id)
        || name.len() > crate::wire::NAME
        || name.trim().is_empty()
        || !name.chars().all(|c| c == ' ' || c.is_ascii_graphic())
        || !(1..=12).contains(&expiry.len())
        || !expiry.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(BAD);
    }
    let expires = expiry.parse::<u64>().map_err(|_| BAD)?;
    if expires <= now {
        return Err(OLD);
    }
    Ok(Player { account: account.into(), name: name.into(), expires })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"a test secret, of these tests only";

    fn why(ticket: &str) -> &'static str {
        check(SECRET, Some(ticket.as_bytes()), 100).unwrap_err()
    }

    #[test]
    fn good() {
        let ann = Player { account: "0a-B_9".into(), name: "Mr. Ann".into(), expires: 101 };
        for body in ["0a-B_9|Mr. Ann|101", "0a-B_9|Mr. Ann|101|50", "0a-B_9|Mr. Ann|101|50|later"] {
            assert_eq!(check(SECRET, Some(sign(SECRET, body).as_bytes()), 100), Ok(ann.clone()));
        }
    }

    #[test]
    fn the_references_signature() {
        assert_eq!(why("a|b|9999999999.f4f4d4c8d4ed5b5c1d6c3a0f7a8b"), BAD);
        assert_eq!(
            sign(b"key", "The quick brown fox jumps over the lazy dog"),
            "The quick brown fox jumps over the lazy dog.f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn refused() {
        assert_eq!(check(SECRET, None, 100), Err(NONE));
        assert_eq!(check(SECRET, Some(b""), 100), Err(NONE));
        assert_eq!(why(&sign(SECRET, "a|b|100")), OLD);
        assert_eq!(why(&sign(b"another secret", "a|b|101")), BAD);
        let good = sign(SECRET, "a|bob|101");
        for changed in [good.replace("bob", "eve"), good[..good.len() - 1].into(), format!("{good}0"), ".".into()] {
            assert_eq!(why(&changed), BAD, "{changed}");
        }
        for body in ["", "a|b", "|b|101", "a||101", "a|b|", "a|b|-1", "a b|b|101", "a|Zo\u{e9}|101"] {
            assert_eq!(why(&sign(SECRET, body)), BAD, "{body}");
        }
        assert_eq!(why(&sign(SECRET, &format!("a|{}|101", "x".repeat(33)))), BAD);
    }
}
