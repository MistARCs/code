//! Manifest files: everything needed to restore one file without the catalog.
//!
//! A manifest file contains
//! 1. the nodes the file is stored on, by alias, with kind and a fingerprint
//!    (so they can be matched even if the user renamed them), and
//! 2. the file manifest: fragment locators in order, k/n, sizes, checksums and
//!    the data key.
//!
//! It is always encrypted, either with the vault (manifest key derived from
//! the master key; needs `vault.json` + master password) or with its own
//! password (needs nothing but the file and that password).
//!
//! Binary layout:
//! ```text
//! mode 1 (vault):    | 1 | nonce 24 | ciphertext |
//! mode 2 (password): | 2 | salt 16 | m_kib u32 | t u32 | p u32 | nonce 24 | ciphertext |
//! ```

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{KdfParams, Keys, hex, open_blob, seal_blob, unhex};
use crate::manifest::FileManifest;

const AAD_VAULT: &[u8] = b"MistARCs manifest v1 vault";
const AAD_PASSWORD: &[u8] = b"MistARCs manifest v1 password";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeRef {
    pub kind: String,
    /// Hash of the node's identifying, non-secret options (endpoint, bucket,
    /// host, user, path, ...). Never contains credentials.
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestBundle {
    pub version: u32,
    /// alias -> node
    pub nodes: BTreeMap<String, NodeRef>,
    pub file: FileManifest,
}

/// How a manifest file is (to be) encrypted.
pub enum BundleKey<'a> {
    Vault(&'a Keys),
    Password(&'a [u8]),
}

impl ManifestBundle {
    pub fn new(file: FileManifest, nodes: BTreeMap<String, NodeRef>) -> Self {
        Self { version: 1, nodes, file }
    }

    pub fn encrypt(&self, key: BundleKey<'_>) -> Result<Vec<u8>> {
        let plain = Zeroizing::new(serde_json::to_vec(self)?);
        Ok(match key {
            BundleKey::Vault(keys) => {
                let mut out = vec![1u8];
                out.extend(seal_blob(&keys.manifest, AAD_VAULT, &plain)?);
                out
            }
            BundleKey::Password(pw) => {
                let kdf = KdfParams::new_random();
                let key = kdf.derive(pw)?;
                let mut out = vec![2u8];
                out.extend(unhex(&kdf.salt)?);
                out.extend(kdf.m_kib.to_le_bytes());
                out.extend(kdf.t.to_le_bytes());
                out.extend(kdf.p.to_le_bytes());
                out.extend(seal_blob(&key, AAD_PASSWORD, &plain)?);
                out
            }
        })
    }

    /// Whether a manifest file needs its own password (true) or the vault (false).
    pub fn needs_password(data: &[u8]) -> Result<bool> {
        match data.first() {
            Some(1) => Ok(false),
            Some(2) => Ok(true),
            _ => bail!("not a MistARCs manifest file"),
        }
    }

    pub fn decrypt(data: &[u8], key: BundleKey<'_>) -> Result<Self> {
        let plain = Zeroizing::new(match (data.first(), key) {
            (Some(1), BundleKey::Vault(keys)) => {
                open_blob(&keys.manifest, AAD_VAULT, &data[1..]).context("manifest cannot be decrypted with this vault")?
            }
            (Some(2), BundleKey::Password(pw)) => {
                ensure!(data.len() > 29, "manifest file too short");
                let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().expect("length checked"));
                let kdf = KdfParams {
                    algorithm: "argon2id".into(),
                    salt: hex(&data[1..17]),
                    m_kib: u32_at(17),
                    t: u32_at(21),
                    p: u32_at(25),
                };
                let key = kdf.derive(pw)?;
                open_blob(&key, AAD_PASSWORD, &data[29..]).map_err(|_| anyhow::anyhow!("wrong manifest password"))?
            }
            (Some(1), BundleKey::Password(_)) => bail!("this manifest is encrypted with the vault, not with a password"),
            (Some(2), BundleKey::Vault(_)) => bail!("this manifest has its own password"),
            _ => bail!("not a MistARCs manifest file"),
        });
        let b: Self = serde_json::from_slice(&plain).context("corrupt manifest")?;
        ensure!(b.version == 1, "unsupported manifest version {}", b.version);
        Ok(b)
    }

    /// Maps the aliases of the manifest to locally configured node names.
    ///
    /// A node matches if kind and fingerprint are equal; otherwise a node with
    /// the same name and kind is used. Returns the manifest with node names
    /// replaced, or an error listing the missing nodes.
    pub fn resolve(&self, local: &BTreeMap<String, NodeRef>) -> Result<FileManifest> {
        let mut map: BTreeMap<&str, &str> = BTreeMap::new();
        let mut missing = Vec::new();
        for (alias, r) in &self.nodes {
            let by_fp = local.iter().find(|(_, l)| l.kind == r.kind && l.fingerprint == r.fingerprint);
            let by_name = local.get_key_value(alias.as_str()).filter(|(_, l)| l.kind == r.kind);
            match by_fp.or(by_name) {
                Some((name, _)) => {
                    map.insert(alias.as_str(), name.as_str());
                }
                None => missing.push(format!("'{alias}' ({}, fingerprint {})", r.kind, r.fingerprint)),
            }
        }
        if !missing.is_empty() {
            bail!("the manifest needs nodes that are not configured: {}", missing.join(", "));
        }
        let mut m = self.file.clone();
        for seg in &mut m.segments {
            for sh in &mut seg.shards {
                sh.node = map[sh.node.as_str()].to_string();
            }
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{VaultFile, random_key};
    use crate::manifest::{SegmentInfo, ShardInfo};
    use uuid::Uuid;

    fn sample() -> ManifestBundle {
        let file = FileManifest {
            file_id: Uuid::new_v4(),
            path: "/a/b.zip".into(),
            size: 10,
            hash: "00".into(),
            k: 1,
            n: 2,
            segment_size: 10,
            dek: hex(random_key().as_ref()),
            created_unix: 0,
            segments: vec![SegmentInfo {
                index: 0,
                len: 10,
                shard_len: 26,
                shards: vec![
                    ShardInfo { index: 0, node: "alpha".into(), locator: "x".into(), hash: "h".into(), hint: None },
                    ShardInfo { index: 1, node: "beta".into(), locator: "y".into(), hash: "h".into(), hint: None },
                ],
            }],
        };
        let nodes = BTreeMap::from([
            ("alpha".to_string(), NodeRef { kind: "s3".into(), fingerprint: "fp-a".into() }),
            ("beta".to_string(), NodeRef { kind: "imap".into(), fingerprint: "fp-b".into() }),
        ]);
        ManifestBundle::new(file, nodes)
    }

    #[test]
    fn vault_and_password_modes() {
        let (_, keys) = VaultFile::create(b"pw").unwrap();
        let b = sample();
        let enc = b.encrypt(BundleKey::Vault(&keys)).unwrap();
        assert!(!ManifestBundle::needs_password(&enc).unwrap());
        assert_eq!(ManifestBundle::decrypt(&enc, BundleKey::Vault(&keys)).unwrap().file.path, "/a/b.zip");

        let enc = b.encrypt(BundleKey::Password(b"file pw")).unwrap();
        assert!(ManifestBundle::needs_password(&enc).unwrap());
        assert!(ManifestBundle::decrypt(&enc, BundleKey::Password(b"nope")).is_err());
        assert_eq!(ManifestBundle::decrypt(&enc, BundleKey::Password(b"file pw")).unwrap().file.size, 10);
        let needle = b"b.zip";
        assert!(!enc.windows(needle.len()).any(|w| w == needle));
    }

    #[test]
    fn resolve_by_fingerprint_and_name() {
        let b = sample();
        let local = BTreeMap::from([
            ("gamma".to_string(), NodeRef { kind: "s3".into(), fingerprint: "fp-a".into() }), // renamed alpha
            ("beta".to_string(), NodeRef { kind: "imap".into(), fingerprint: "other".into() }), // same name
        ]);
        let m = b.resolve(&local).unwrap();
        assert_eq!(m.segments[0].shards[0].node, "gamma");
        assert_eq!(m.segments[0].shards[1].node, "beta");
        let err = b.resolve(&BTreeMap::new()).unwrap_err().to_string();
        assert!(err.contains("'alpha'") && err.contains("'beta'"));
    }
}
