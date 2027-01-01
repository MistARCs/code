//! The database mirror of local mode: vault and catalog are written to the
//! storages after every change, found there with the master password and
//! the second factor. So that this needs no second factor on every change,
//! the locator (derived from both) is kept on this computer in `db.key`,
//! sealed with a key of the vault: it opens only with the master password,
//! like everything else in the home. `db.key` also remembers the database
//! generation this computer wrote last, so a change another computer made
//! meanwhile is not overwritten.

use std::path::Path;

use anyhow::{Context, Result};
use mistarcs_core::crypto::{Keys, SecretKey, hex, open_blob, seal_blob, unhex_key};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const AAD: &[u8] = b"MistARCs database mirror v1";

/// What `db.key` keeps.
pub(crate) struct Mirror {
    /// the locator's root (password + second factor)
    pub(crate) root: SecretKey,
    /// the database generation this computer wrote or read last; None
    /// before the first write
    pub(crate) generation: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    root: String,
    generation: Option<u64>,
}

impl Drop for Stored {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.root.zeroize();
    }
}

/// `db.key`, or None when there is none.
pub(crate) fn load(path: &Path, keys: &Keys) -> Result<Option<Mirror>> {
    let blob = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let plain = Zeroizing::new(open_blob(&keys.catalog, AAD, &blob).context("cannot open db.key (another vault?)")?);
    let stored: Stored = serde_json::from_slice(&plain).context("db.key is damaged")?;
    Ok(Some(Mirror { root: unhex_key(&stored.root)?, generation: stored.generation }))
}

/// Writes `db.key` (through a temporary file).
pub(crate) fn save(path: &Path, keys: &Keys, m: &Mirror) -> Result<()> {
    let stored = Stored { root: hex(m.root.as_ref()), generation: m.generation };
    let plain = Zeroizing::new(serde_json::to_vec(&stored)?);
    let blob = seal_blob(&keys.catalog, AAD, &plain)?;
    let tmp = path.with_extension("key.tmp");
    std::fs::write(&tmp, blob).with_context(|| format!("cannot write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mistarcs_core::crypto::random_key;

    #[test]
    fn db_key_opens_only_with_its_vault() {
        let dir = std::env::temp_dir().join(format!("mistarcs-mirror-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.key");
        let keys = Keys::from_master(random_key());
        assert!(load(&path, &keys).unwrap().is_none());
        let root = random_key();
        save(&path, &keys, &Mirror { root: root.clone(), generation: Some(7) }).unwrap();
        let m = load(&path, &keys).unwrap().unwrap();
        assert_eq!(m.root.as_ref(), root.as_ref());
        assert_eq!(m.generation, Some(7));
        assert!(load(&path, &Keys::from_master(random_key())).is_err(), "another vault cannot open it");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
