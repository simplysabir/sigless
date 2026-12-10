//! The pending-action file: the one action this wallet has committed to (or
//! is about to) under its current lock.
//!
//! ```json
//! { "index": 3, "expiry_slot": 123456, "action": [bytes] }
//! ```
//!
//! It is written before the commit is sent. With the master seed, these three
//! values are enough to rebuild the exact entry and the reveal, so a spend
//! that was interrupted can be finished with `sigless resume`. While the file
//! exists the CLI will not start another action: a second, different commit
//! under the same lock could never run.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// The lock index the action was committed under.
    pub index: u64,
    /// The last slot in which the action may run.
    pub expiry_slot: u64,
    /// The action bytes, as hashed into the entry and shown in the reveal.
    pub action: Vec<u8>,
}

/// The pending file for `sigless-wallet.json` is `sigless-wallet.pending.json`.
#[must_use]
pub fn pending_path(wallet_path: &Path) -> PathBuf {
    wallet_path.with_extension("pending.json")
}

impl Pending {
    /// Writes the file. Refuses to overwrite one that is already there.
    pub fn create(&self, path: &Path) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| {
                format!(
                    "could not create {} (does it already exist?)",
                    path.display()
                )
            })?;
        serde_json::to_writer(&mut file, self)?;
        file.write_all(b"\n")?;
        // The commit must not be sent before this file is safely on disk.
        file.sync_all()?;
        Ok(())
    }

    /// The pending action, or `None` if there is no file.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("could not open {}", path.display()));
            }
        };
        serde_json::from_reader(file)
            .map(Some)
            .with_context(|| format!("{} is not a valid pending-action file", path.display()))
    }

    pub fn remove(path: &Path) -> Result<()> {
        std::fs::remove_file(path).with_context(|| format!("could not remove {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_file_round_trips_and_is_never_overwritten() {
        let path =
            std::env::temp_dir().join(format!("sigless-test-{}.pending.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert_eq!(Pending::load(&path).unwrap(), None);

        let pending = Pending {
            index: 3,
            expiry_slot: 99,
            action: vec![1],
        };
        pending.create(&path).unwrap();
        assert_eq!(Pending::load(&path).unwrap(), Some(pending.clone()));
        assert!(pending.create(&path).is_err());

        Pending::remove(&path).unwrap();
        assert_eq!(Pending::load(&path).unwrap(), None);
    }
}
