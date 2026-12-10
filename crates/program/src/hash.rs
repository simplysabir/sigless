//! The hashes sigless is built from. All of them are SHA-256.
//!
//! ```text
//! secret_i = HMAC-SHA256(master_seed,
//!              "sigless/v1/secret" || genesis_hash || program_id || wallet_salt || i)
//! lock_i   = SHA256("sigless/v1/lock" || secret_i)
//! body     = SHA256("sigless/v1/body" || secret_i || program_id || wallet || i || action)
//! tag      = SHA256("sigless/v1/tag"  || secret_i || body || next_lock || expiry_slot)
//! ```
//!
//! Integers are 8 bytes, little-endian. Every part has a fixed length except
//! the action, which comes last, so no two different inputs join into the same
//! bytes. The three hash inputs start with different text and have different
//! lengths (lock 47, tag 118, body 120 or 160), so a hash of one kind can
//! never be passed off as another.
//!
//! On Solana, `hashv` calls the `sol_sha256` syscall. Everywhere else it uses
//! the `sha2` crate. Passing several slices to `hashv` hashes them as if they
//! were joined end to end.

use pinocchio::Address;
use solana_sha256_hasher::hashv;

/// The 32-byte value that opens a lock. Whoever reveals it first, with an
/// entry already on chain, decides what the wallet does.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Secret(pub [u8; 32]);

/// The hash of a secret. The wallet stores the lock, never the secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lock(pub [u8; 32]);

/// Public random bytes that make a wallet's address and secrets unique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletSalt(pub [u8; 16]);

const LOCK_DOMAIN: &[u8] = b"sigless/v1/lock";
const BODY_DOMAIN: &[u8] = b"sigless/v1/body";
const TAG_DOMAIN: &[u8] = b"sigless/v1/tag";

/// The lock that `secret` opens.
#[must_use]
pub fn lock_of(secret: &Secret) -> Lock {
    Lock(hashv(&[LOCK_DOMAIN, &secret.0]).to_bytes())
}

/// Binds an action to one lock of one wallet.
///
/// The secret is part of the input so that nobody can find the action by
/// hashing likely recipients and amounts and comparing.
#[must_use]
pub fn body_hash(
    secret: &Secret,
    program_id: &Address,
    wallet: &Address,
    index: u64,
    action_bytes: &[u8],
) -> [u8; 32] {
    hashv(&[
        BODY_DOMAIN,
        &secret.0,
        program_id.as_ref(),
        wallet.as_ref(),
        &index.to_le_bytes(),
        action_bytes,
    ])
    .to_bytes()
}

/// Proves that whoever made an entry knew the secret, and covers every other
/// field of the entry. Changing any field makes the tag wrong.
#[must_use]
pub fn tag_hash(secret: &Secret, body: &[u8; 32], next_lock: &Lock, expiry_slot: u64) -> [u8; 32] {
    hashv(&[
        TAG_DOMAIN,
        &secret.0,
        body,
        &next_lock.0,
        &expiry_slot.to_le_bytes(),
    ])
    .to_bytes()
}

/// Derives the secret for lock number `index` from the master seed.
///
/// The cluster's genesis hash is part of the input. A secret revealed on
/// devnet is then a different value from the mainnet secret at the same index.
#[cfg(feature = "client")]
#[must_use]
pub fn derive_secret(
    master_seed: &[u8; 32],
    genesis_hash: &[u8; 32],
    program_id: &Address,
    wallet_salt: &WalletSalt,
    index: u64,
) -> Secret {
    use hmac::digest::KeyInit;
    use hmac::{Hmac, Mac};

    // HMAC pads any key shorter than the 64-byte SHA-256 block with zeros.
    // Padding it here gives the same result and lets us use the constructor
    // that cannot fail.
    let mut padded_key = [0u8; 64];
    padded_key[..32].copy_from_slice(master_seed);

    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new(&padded_key.into());
    mac.update(b"sigless/v1/secret");
    mac.update(genesis_hash);
    mac.update(program_id.as_ref());
    mac.update(&wallet_salt.0);
    mac.update(&index.to_le_bytes());
    Secret(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The expected values below were computed with Python's hashlib and hmac
    // from the formulas at the top of this file, not with this code.

    const MASTER_SEED: [u8; 32] = [0x11; 32];
    const GENESIS_HASH: [u8; 32] = [0x22; 32];
    const OTHER_GENESIS_HASH: [u8; 32] = [0x23; 32];
    const PROGRAM_ID: Address = Address::new_from_array([0x33; 32]);
    const WALLET_SALT: WalletSalt = WalletSalt([0x44; 16]);
    const WALLET: Address = Address::new_from_array([0x55; 32]);
    const EXPIRY_SLOT: u64 = 0x0102_0304_0506_0708;

    /// Transfer 1 SOL to the address made of 0x66 bytes.
    fn transfer_action_bytes() -> [u8; 41] {
        let mut bytes = [0x66; 41];
        bytes[0] = 0;
        bytes[33..].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        bytes
    }

    fn secret(index: u64) -> Secret {
        derive_secret(
            &MASTER_SEED,
            &GENESIS_HASH,
            &PROGRAM_ID,
            &WALLET_SALT,
            index,
        )
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn secret_matches_test_vector() {
        assert_eq!(
            hex(&secret(0).0),
            "26527c8f35f1685cc4aa05966a9625f4511685dfbb7dbbab4635853c5913ecbe"
        );
        assert_eq!(
            hex(&secret(1).0),
            "cd8b73e10c73a7b698f8c4f110ec7cf775190bdfb5c15f6cbba13f407b7537a4"
        );
    }

    #[test]
    fn lock_matches_test_vector() {
        assert_eq!(
            hex(&lock_of(&secret(0)).0),
            "01cab5887cdacbd18304f80a5e6f828aa553a3d7aa5dee23483088c7fcdebcf5"
        );
        assert_eq!(
            hex(&lock_of(&secret(1)).0),
            "1c75ad2e2638946babc917d952a42ef53ba225b8d3af6253b1f2ad4a30fe9fca"
        );
    }

    #[test]
    fn body_matches_test_vector() {
        let transfer_body = body_hash(
            &secret(0),
            &PROGRAM_ID,
            &WALLET,
            0,
            &transfer_action_bytes(),
        );
        assert_eq!(
            hex(&transfer_body),
            "17f0ab47b0f2833cf57d5fc8b7d1dcdfa324bd70b2869e11311f4426648418af"
        );
        let rotate_body = body_hash(&secret(0), &PROGRAM_ID, &WALLET, 0, &[1]);
        assert_eq!(
            hex(&rotate_body),
            "bfb2a0b494739b54665a88259442313bc733f1279d21f1ecc49f928750e2266c"
        );
    }

    #[test]
    fn tag_matches_test_vector() {
        let body = body_hash(
            &secret(0),
            &PROGRAM_ID,
            &WALLET,
            0,
            &transfer_action_bytes(),
        );
        let tag = tag_hash(&secret(0), &body, &lock_of(&secret(1)), EXPIRY_SLOT);
        assert_eq!(
            hex(&tag),
            "f923cb5a8776686c2fe7f24af869b0b0f38bd328bb7d292eb629ba462197c7d9"
        );
    }

    /// The same seed, program, salt and index on another cluster must give a
    /// different secret and lock. Otherwise a devnet reveal would expose the
    /// mainnet secret.
    #[test]
    fn another_cluster_gets_a_different_secret_and_lock() {
        let other = derive_secret(
            &MASTER_SEED,
            &OTHER_GENESIS_HASH,
            &PROGRAM_ID,
            &WALLET_SALT,
            0,
        );
        assert_eq!(
            hex(&other.0),
            "35cd9fe8945c553f00657a0ae6446fab4f0ae29e582344cf84b72509a4239f87"
        );
        assert_eq!(
            hex(&lock_of(&other).0),
            "e5ef0976b4fa0ea3dd2cb2cfca7159eb121a458de5f72b978581e26156d6a5d8"
        );
        assert!(other != secret(0));
        assert_ne!(lock_of(&other), lock_of(&secret(0)));
    }

    #[test]
    fn every_input_changes_the_secret() {
        let base = secret(0);
        let other_seed = derive_secret(&[0x12; 32], &GENESIS_HASH, &PROGRAM_ID, &WALLET_SALT, 0);
        let other_program = derive_secret(
            &MASTER_SEED,
            &GENESIS_HASH,
            &Address::new_from_array([0x34; 32]),
            &WALLET_SALT,
            0,
        );
        let other_salt = derive_secret(
            &MASTER_SEED,
            &GENESIS_HASH,
            &PROGRAM_ID,
            &WalletSalt([0x45; 16]),
            0,
        );
        assert!(base != other_seed);
        assert!(base != other_program);
        assert!(base != other_salt);
        assert!(base != secret(1));
    }

    #[test]
    fn every_input_changes_the_body() {
        let action = transfer_action_bytes();
        let base = body_hash(&secret(0), &PROGRAM_ID, &WALLET, 0, &action);
        let other_wallet = Address::new_from_array([0x56; 32]);
        let other_program = Address::new_from_array([0x34; 32]);
        assert_ne!(
            base,
            body_hash(&secret(1), &PROGRAM_ID, &WALLET, 0, &action)
        );
        assert_ne!(
            base,
            body_hash(&secret(0), &other_program, &WALLET, 0, &action)
        );
        assert_ne!(
            base,
            body_hash(&secret(0), &PROGRAM_ID, &other_wallet, 0, &action)
        );
        assert_ne!(
            base,
            body_hash(&secret(0), &PROGRAM_ID, &WALLET, 1, &action)
        );
        assert_ne!(base, body_hash(&secret(0), &PROGRAM_ID, &WALLET, 0, &[1]));
    }

    #[test]
    fn every_input_changes_the_tag() {
        let body = [0x77; 32];
        let next_lock = Lock([0x88; 32]);
        let base = tag_hash(&secret(0), &body, &next_lock, EXPIRY_SLOT);
        assert_ne!(base, tag_hash(&secret(1), &body, &next_lock, EXPIRY_SLOT));
        assert_ne!(
            base,
            tag_hash(&secret(0), &[0x78; 32], &next_lock, EXPIRY_SLOT)
        );
        assert_ne!(
            base,
            tag_hash(&secret(0), &body, &Lock([0x89; 32]), EXPIRY_SLOT)
        );
        assert_ne!(
            base,
            tag_hash(&secret(0), &body, &next_lock, EXPIRY_SLOT + 1)
        );
    }
}
