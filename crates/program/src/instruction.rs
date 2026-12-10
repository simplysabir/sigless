//! Instruction data. The first byte says which instruction it is.
//! Integers are little-endian.
//!
//! `Initialize` (tag 0): `wallet_salt (16) || first_lock (32)`
//!
//! | # | Account        | Signer | Writable |
//! |---|----------------|--------|----------|
//! | 0 | payer          | yes    | yes      |
//! | 1 | wallet         | no     | yes      |
//! | 2 | system program | no     | no       |
//!
//! `Commit` (tag 1): `entry (104)` (see `wallet.rs` for the entry layout)
//!
//! | # | Account        | Signer | Writable |
//! |---|----------------|--------|----------|
//! | 0 | payer          | yes    | yes      |
//! | 1 | wallet         | no     | yes      |
//! | 2 | system program | no     | no       |
//!
//! `Reveal` (tag 2): `secret (32) || entry_index (4) || action` (see
//! `action.rs`). The action is everything after the entry index.
//!
//! | # | Account                       | Signer | Writable |
//! |---|-------------------------------|--------|----------|
//! | 0 | wallet                        | no     | yes      |
//! | 1 | recipient (transfer SOL only) | no     | yes      |
//!
//! `Scan` (tag 3): `secret (32) || up_to (4)`
//!
//! | # | Account | Signer | Writable |
//! |---|---------|--------|----------|
//! | 0 | wallet  | no     | yes      |
//!
//! `Reveal` and `Scan` need no signer. The secret is the only authority.
//! `Initialize` and `Commit` need the payer's signature only because the
//! payer's SOL pays the rent.

use crate::byte_io::ByteReader;
use crate::error::SiglessError;
use crate::hash::{Lock, Secret, WalletSalt};
use crate::wallet::ENTRY_LEN;

const TAG_INITIALIZE: u8 = 0;
const TAG_COMMIT: u8 = 1;
const TAG_REVEAL: u8 = 2;
const TAG_SCAN: u8 = 3;

pub(crate) enum SiglessInstruction<'a> {
    Initialize {
        wallet_salt: WalletSalt,
        first_lock: Lock,
    },
    Commit {
        entry: &'a [u8; ENTRY_LEN],
    },
    Reveal {
        secret: Secret,
        entry_index: u32,
        action_bytes: &'a [u8],
    },
    Scan {
        secret: Secret,
        up_to: u32,
    },
}

impl<'a> SiglessInstruction<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, SiglessError> {
        Self::read(data).ok_or(SiglessError::InvalidInstructionData)
    }

    fn read(data: &'a [u8]) -> Option<Self> {
        let (&tag, body) = data.split_first()?;
        let mut reader = ByteReader::new(body);
        let instruction = match tag {
            TAG_INITIALIZE => Self::Initialize {
                wallet_salt: WalletSalt(*reader.read_array()?),
                first_lock: Lock(*reader.read_array()?),
            },
            TAG_COMMIT => Self::Commit {
                entry: reader.read_array()?,
            },
            TAG_REVEAL => Self::Reveal {
                secret: Secret(*reader.read_array()?),
                entry_index: reader.read_u32_le()?,
                action_bytes: reader.read_rest(),
            },
            TAG_SCAN => Self::Scan {
                secret: Secret(*reader.read_array()?),
                up_to: reader.read_u32_le()?,
            },
            _unknown_tag => return None,
        };
        reader.is_empty().then_some(instruction)
    }
}

/// Builds `Initialize` instruction data.
#[cfg(feature = "client")]
#[must_use]
pub fn initialize_data(wallet_salt: &WalletSalt, first_lock: &Lock) -> alloc::vec::Vec<u8> {
    [&[TAG_INITIALIZE][..], &wallet_salt.0, &first_lock.0].concat()
}

/// Builds `Commit` instruction data.
#[cfg(feature = "client")]
#[must_use]
pub fn commit_data(entry: &[u8; ENTRY_LEN]) -> alloc::vec::Vec<u8> {
    [&[TAG_COMMIT][..], entry].concat()
}

/// Builds `Reveal` instruction data.
#[cfg(feature = "client")]
#[must_use]
pub fn reveal_data(secret: &Secret, entry_index: u32, action_bytes: &[u8]) -> alloc::vec::Vec<u8> {
    [
        &[TAG_REVEAL][..],
        &secret.0,
        &entry_index.to_le_bytes(),
        action_bytes,
    ]
    .concat()
}

/// Builds `Scan` instruction data.
#[cfg(feature = "client")]
#[must_use]
pub fn scan_data(secret: &Secret, up_to: u32) -> alloc::vec::Vec<u8> {
    [&[TAG_SCAN][..], &secret.0, &up_to.to_le_bytes()].concat()
}
