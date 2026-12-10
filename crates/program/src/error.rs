use pinocchio::error::ProgramError;

/// Errors returned by the program. On-chain each one becomes
/// `ProgramError::Custom(code)`, where `code` is the number shown here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[repr(u32)]
pub enum SiglessError {
    #[error("the instruction data is malformed")]
    InvalidInstructionData = 0,
    #[error("the action is malformed")]
    InvalidAction = 1,
    #[error("the secret does not open the wallet's current lock")]
    WrongSecret = 2,
    #[error("the entry index is outside the range that may be used")]
    InvalidEntryIndex = 3,
    #[error("an earlier entry was made with this secret and must be revealed first")]
    EarlierEntryExists = 4,
    #[error("the entry was not made with this secret")]
    InvalidTag = 5,
    #[error("the action is not the one the entry was made for")]
    WrongAction = 6,
    #[error("the recipient account does not match the action")]
    WrongRecipient = 7,
    #[error("the recipient cannot be the wallet itself")]
    RecipientIsWallet = 8,
    #[error("the transfer would leave the wallet below its rent-exempt minimum")]
    InsufficientFunds = 9,
    #[error("the account is not at the wallet address for this salt and lock")]
    WrongWalletAddress = 10,
    #[error("the wallet is already initialized")]
    WalletAlreadyInitialized = 11,
    #[error("the account is not an initialized wallet")]
    WalletNotInitialized = 12,
    #[error("an account that must be writable is read-only")]
    AccountNotWritable = 13,
    #[error("the wallet has used every lock index")]
    IndexExhausted = 14,
    #[error("a lamport balance would overflow")]
    LamportOverflow = 15,
    #[error("the wallet account cannot hold more entries")]
    WalletFull = 16,
}

impl From<SiglessError> for ProgramError {
    fn from(error: SiglessError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

impl SiglessError {
    /// The error for a `ProgramError::Custom` code, if the code is one of ours.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        let error = match code {
            0 => Self::InvalidInstructionData,
            1 => Self::InvalidAction,
            2 => Self::WrongSecret,
            3 => Self::InvalidEntryIndex,
            4 => Self::EarlierEntryExists,
            5 => Self::InvalidTag,
            6 => Self::WrongAction,
            7 => Self::WrongRecipient,
            8 => Self::RecipientIsWallet,
            9 => Self::InsufficientFunds,
            10 => Self::WrongWalletAddress,
            11 => Self::WalletAlreadyInitialized,
            12 => Self::WalletNotInitialized,
            13 => Self::AccountNotWritable,
            14 => Self::IndexExhausted,
            15 => Self::LamportOverflow,
            16 => Self::WalletFull,
            _not_ours => return None,
        };
        Some(error)
    }
}

#[cfg(test)]
mod tests {
    use super::SiglessError;

    #[test]
    fn every_code_maps_back_to_its_error() {
        for code in 0..=16 {
            let error = SiglessError::from_code(code);
            assert_eq!(error.map(|error| error as u32), Some(code));
        }
        assert_eq!(SiglessError::from_code(17), None);
    }
}
