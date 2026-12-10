//! The wallet account.
//!
//! A wallet is a PDA owned by this program. Its address comes from the
//! wallet's salt and its first lock, so anyone can create the account, but
//! only with the lock the address was made from. Nobody can create a wallet
//! at someone else's address with a different lock.
//!
//! Account data layout (integers are little-endian):
//!
//! | Bytes   | Field                                           |
//! |---------|-------------------------------------------------|
//! | 0       | layout version (1)                              |
//! | 1       | PDA bump                                        |
//! | 2..18   | wallet salt                                     |
//! | 18..50  | first lock (part of the address)                |
//! | 50..82  | current lock                                    |
//! | 82..90  | current lock index                              |
//! | 90..94  | scan cursor                                     |
//! | 94..98  | entry count                                     |
//! | 98..    | pending entries, 104 bytes each, oldest first   |
//!
//! Every entry before the scan cursor is known not to have been made with the
//! current secret. Only `Scan` moves the cursor forward.
//!
//! One entry:
//!
//! | Bytes   | Field                                           |
//! |---------|-------------------------------------------------|
//! | 0..32   | tag                                             |
//! | 32..64  | next lock                                       |
//! | 64..72  | last slot in which the action may run           |
//! | 72..104 | body                                            |

use pinocchio::Address;

use crate::byte_io::{ByteReader, ByteWriter};
use crate::error::SiglessError;
use crate::hash::{Lock, Secret, WalletSalt, tag_hash};

pub const WALLET_SEED_PREFIX: &[u8] = b"sigless";
pub const WALLET_HEADER_LEN: usize = 98;
pub const ENTRY_LEN: usize = 104;
/// Solana's limit on the size of any account: 10 MiB.
pub const MAX_ACCOUNT_LEN: usize = 10 * 1024 * 1024;
const LAYOUT_VERSION: u8 = 1;

/// The PDA seeds of a wallet, without the bump.
#[must_use]
pub fn wallet_seeds<'a>(wallet_salt: &'a WalletSalt, first_lock: &'a Lock) -> [&'a [u8]; 3] {
    [WALLET_SEED_PREFIX, &wallet_salt.0, &first_lock.0]
}

/// Finds the wallet address and its PDA bump.
#[must_use]
pub fn find_wallet_address(
    program_id: &Address,
    wallet_salt: &WalletSalt,
    first_lock: &Lock,
) -> (Address, u8) {
    Address::find_program_address(&wallet_seeds(wallet_salt, first_lock), program_id)
}

/// The decoded header of a wallet account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletState {
    pub bump: u8,
    pub wallet_salt: WalletSalt,
    pub first_lock: Lock,
    pub current_lock: Lock,
    pub current_index: u64,
    pub scan_cursor: u32,
    pub entry_count: u32,
}

impl WalletState {
    /// Reads the header. `data` is the whole account, and its length must
    /// match the entry count.
    pub fn read(data: &[u8]) -> Result<Self, SiglessError> {
        let state = Self::read_fields(&mut ByteReader::new(data))
            .ok_or(SiglessError::WalletNotInitialized)?;
        if Some(data.len()) != account_len(state.entry_count) {
            return Err(SiglessError::WalletNotInitialized);
        }
        Ok(state)
    }

    /// Writes the header at the start of `data` and leaves the entries alone.
    pub fn write(&self, data: &mut [u8]) -> Result<(), SiglessError> {
        self.write_fields(&mut ByteWriter::new(data))
            .ok_or(SiglessError::WalletNotInitialized)
    }

    fn read_fields(reader: &mut ByteReader<'_>) -> Option<Self> {
        if reader.read_u8()? != LAYOUT_VERSION {
            return None;
        }
        Some(Self {
            bump: reader.read_u8()?,
            wallet_salt: WalletSalt(*reader.read_array()?),
            first_lock: Lock(*reader.read_array()?),
            current_lock: Lock(*reader.read_array()?),
            current_index: reader.read_u64_le()?,
            scan_cursor: reader.read_u32_le()?,
            entry_count: reader.read_u32_le()?,
        })
    }

    fn write_fields(&self, writer: &mut ByteWriter<'_>) -> Option<()> {
        writer.write(&[LAYOUT_VERSION, self.bump])?;
        writer.write(&self.wallet_salt.0)?;
        writer.write(&self.first_lock.0)?;
        writer.write(&self.current_lock.0)?;
        writer.write(&self.current_index.to_le_bytes())?;
        writer.write(&self.scan_cursor.to_le_bytes())?;
        writer.write(&self.entry_count.to_le_bytes())
    }
}

/// The size of a wallet account that holds `entry_count` entries.
#[must_use]
pub fn account_len(entry_count: u32) -> Option<usize> {
    (entry_count as usize)
        .checked_mul(ENTRY_LEN)?
        .checked_add(WALLET_HEADER_LEN)
}

/// The pending entries of a wallet account, oldest first. `data` is the whole
/// account.
#[must_use]
pub fn entries(data: &[u8]) -> &[[u8; ENTRY_LEN]] {
    let entry_bytes = data.get(WALLET_HEADER_LEN..).unwrap_or_default();
    entry_bytes.as_chunks().0
}

/// One pending entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub tag: [u8; 32],
    pub next_lock: Lock,
    pub expiry_slot: u64,
    pub body: [u8; 32],
}

impl Entry {
    #[must_use]
    pub fn from_bytes(bytes: &[u8; ENTRY_LEN]) -> Self {
        let (tag, rest) = bytes.split_first_chunk().expect("an entry is 104 bytes");
        let (next_lock, rest) = rest.split_first_chunk().expect("an entry is 104 bytes");
        let (expiry_slot, rest) = rest.split_first_chunk().expect("an entry is 104 bytes");
        let body = rest.first_chunk().expect("an entry is 104 bytes");
        Self {
            tag: *tag,
            next_lock: Lock(*next_lock),
            expiry_slot: u64::from_le_bytes(*expiry_slot),
            body: *body,
        }
    }

    /// True if the entry was made by someone who knew `secret`, and no field
    /// has been changed since.
    #[must_use]
    pub fn has_valid_tag(&self, secret: &Secret) -> bool {
        tag_hash(secret, &self.body, &self.next_lock, self.expiry_slot) == self.tag
    }

    /// Makes an entry with a valid tag for `secret`.
    #[cfg(feature = "client")]
    #[must_use]
    pub fn new(secret: &Secret, body: [u8; 32], next_lock: Lock, expiry_slot: u64) -> Self {
        Self {
            tag: tag_hash(secret, &body, &next_lock, expiry_slot),
            next_lock,
            expiry_slot,
            body,
        }
    }

    #[cfg(feature = "client")]
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ENTRY_LEN] {
        let mut bytes = [0; ENTRY_LEN];
        bytes[..32].copy_from_slice(&self.tag);
        bytes[32..64].copy_from_slice(&self.next_lock.0);
        bytes[64..72].copy_from_slice(&self.expiry_slot.to_le_bytes());
        bytes[72..].copy_from_slice(&self.body);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_survives_encoding_and_decoding() {
        let entry = Entry::new(&Secret([1; 32]), [2; 32], Lock([3; 32]), 99);
        assert_eq!(Entry::from_bytes(&entry.to_bytes()), entry);
        assert!(entry.has_valid_tag(&Secret([1; 32])));
        assert!(!entry.has_valid_tag(&Secret([4; 32])));
    }

    #[test]
    fn header_length_must_match_entry_count() {
        let state = WalletState {
            bump: 255,
            wallet_salt: WalletSalt([1; 16]),
            first_lock: Lock([2; 32]),
            current_lock: Lock([3; 32]),
            current_index: 7,
            scan_cursor: 1,
            entry_count: 2,
        };
        let mut data = vec![0; WALLET_HEADER_LEN + 2 * ENTRY_LEN];
        state.write(&mut data).unwrap();
        assert_eq!(WalletState::read(&data), Ok(state));
        assert_eq!(entries(&data).len(), 2);

        data.push(0);
        assert_eq!(
            WalletState::read(&data),
            Err(SiglessError::WalletNotInitialized)
        );
    }
}
