//! The action: what a wallet does when an entry is revealed.
//!
//! Layout (integers are little-endian):
//!
//! | Bytes | Field                                     |
//! |-------|-------------------------------------------|
//! | 1     | action type: 0 = transfer SOL, 1 = rotate |
//! | 32    | recipient (transfer SOL only)             |
//! | 8     | lamports (transfer SOL only)              |
//!
//! These bytes go into the entry's `body` hash at commit time and are shown
//! in full at reveal time.

use pinocchio::Address;

use crate::byte_io::ByteReader;
use crate::error::SiglessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Move `lamports` from the wallet to `recipient`.
    TransferSol { recipient: Address, lamports: u64 },
    /// Do nothing except move to the next lock.
    Rotate,
}

const ACTION_TRANSFER_SOL: u8 = 0;
const ACTION_ROTATE: u8 = 1;

impl Action {
    /// Decodes an action. Rejects an unknown type and any extra bytes at the end.
    pub fn parse(bytes: &[u8]) -> Result<Self, SiglessError> {
        Self::read_fields(&mut ByteReader::new(bytes)).ok_or(SiglessError::InvalidAction)
    }

    fn read_fields(reader: &mut ByteReader<'_>) -> Option<Self> {
        let action = match reader.read_u8()? {
            ACTION_TRANSFER_SOL => Self::TransferSol {
                recipient: Address::new_from_array(*reader.read_array()?),
                lamports: reader.read_u64_le()?,
            },
            ACTION_ROTATE => Self::Rotate,
            _unknown_action => return None,
        };
        reader.is_empty().then_some(action)
    }

    /// Encodes the action into the bytes that get hashed and revealed.
    #[cfg(feature = "client")]
    #[must_use]
    pub fn to_bytes(&self) -> alloc::vec::Vec<u8> {
        match self {
            Self::TransferSol {
                recipient,
                lamports,
            } => [
                &[ACTION_TRANSFER_SOL][..],
                recipient.as_ref(),
                &lamports.to_le_bytes(),
            ]
            .concat(),
            Self::Rotate => alloc::vec![ACTION_ROTATE],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_survive_encoding_and_decoding() {
        let transfer = Action::TransferSol {
            recipient: Address::new_from_array([7; 32]),
            lamports: 42,
        };
        assert_eq!(transfer.to_bytes().len(), 41);
        assert_eq!(Action::parse(&transfer.to_bytes()), Ok(transfer));
        assert_eq!(
            Action::parse(&Action::Rotate.to_bytes()),
            Ok(Action::Rotate)
        );
    }

    #[test]
    fn malformed_actions_are_rejected() {
        let transfer = Action::TransferSol {
            recipient: Address::new_from_array([7; 32]),
            lamports: 42,
        }
        .to_bytes();
        for bytes in [
            &[][..],
            &[2],
            &[1, 0],
            &transfer[..40],
            &[&transfer[..], &[0]].concat(),
        ] {
            assert_eq!(Action::parse(bytes), Err(SiglessError::InvalidAction));
        }
    }
}
