//! Cryptography: vault (password -> master key), key derivation and
//! authenticated encryption.
//!
//! Key hierarchy:
//!
//! ```text
//! password --Argon2id(salt)--> KEK --unwraps--> master key (random, 256 bit)
//!     (one key slot per password / factor; all slots unwrap the same master key)
//! master key --BLAKE3 derive_key--> header key   maintenance: identify, check,
//!                               |                 rebuild fragments; no content
//!                               +--> content key  wraps the per-file data keys
//!                               +--> catalog key  local catalog
//!                               +--> manifest key exported manifest files
//! per file: random data key (DEK) --> segment encryption
//!           the DEK is stored in the catalog and, wrapped with the content
//!           key, inside every (encrypted) fragment header.
//! ```
//!
//! The header key alone allows maintenance (e.g. by a monitoring VM: find,
//! verify and recreate fragments) but never decrypts file contents.
//! Changing a password only re-wraps the master key; fragments stay valid.
//! All encryption is XChaCha20-Poly1305.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail, ensure};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

pub type SecretKey = Zeroizing<[u8; KEY_LEN]>;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("operating system random number generator failed");
    b
}

/// `len` random bytes (e.g. incompressible test data).
pub fn random_bytes_vec(len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    getrandom::fill(&mut b).expect("operating system random number generator failed");
    b
}

pub fn random_key() -> SecretKey {
    Zeroizing::new(random_bytes::<KEY_LEN>())
}

fn cipher(key: &[u8; KEY_LEN]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(key).expect("key length is 32")
}

/// Encrypts and authenticates `plain`; `aad` is authenticated but not encrypted.
pub fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    cipher(key)
        .encrypt(&XNonce::from(*nonce), Payload { msg: plain, aad })
        .map_err(|_| anyhow!("encryption failed"))
}

/// Decrypts and verifies; fails on a wrong key or any modification.
pub fn open(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    cipher(key)
        .decrypt(&XNonce::from(*nonce), Payload { msg: ct, aad })
        .map_err(|_| anyhow!("decryption failed (wrong key or modified data)"))
}

/// Encrypts a blob with a random nonce: `nonce || ciphertext`.
pub fn seal_blob(key: &[u8; KEY_LEN], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_bytes::<NONCE_LEN>();
    let mut out = nonce.to_vec();
    out.extend(seal(key, &nonce, aad, plain)?);
    Ok(out)
}

pub fn open_blob(key: &[u8; KEY_LEN], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    ensure!(blob.len() >= NONCE_LEN + TAG_LEN, "encrypted data too short");
    let nonce: [u8; NONCE_LEN] = blob[..NONCE_LEN].try_into().expect("length checked");
    open(key, &nonce, aad, &blob[NONCE_LEN..])
}

// ---------------------------------------------------------------------------
// keys

/// Keys derived from the master key, held in memory while the vault is open.
pub struct Keys {
    master: SecretKey,
    /// maintenance key for fragment headers (no access to contents)
    pub header: SecretKey,
    /// wraps per-file data keys
    pub content: SecretKey,
    pub catalog: SecretKey,
    pub manifest: SecretKey,
    /// encrypts stored account credentials (`vault:` option values)
    pub secrets: SecretKey,
}

impl Keys {
    pub fn from_master(master: SecretKey) -> Self {
        let derive = |purpose: &str| Zeroizing::new(blake3::derive_key(&format!("MistARCs v1 {purpose} key"), master.as_ref()));
        Self {
            header: derive("fragment header"),
            content: derive("content"),
            catalog: derive("catalog"),
            manifest: derive("manifest"),
            secrets: derive("account secrets"),
            master,
        }
    }

    pub fn master(&self) -> &[u8; KEY_LEN] {
        &self.master
    }
}

// ---------------------------------------------------------------------------
// data key wrapping

/// Length of a wrapped data key (key + tag). The nonce is derived from the
/// file id, which is random and unique per file version.
pub const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN;

fn wrap_nonce(file_id: Uuid) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[..16].copy_from_slice(file_id.as_bytes());
    n
}

pub fn wrap_dek(content_key: &[u8; KEY_LEN], file_id: Uuid, dek: &[u8; KEY_LEN]) -> Result<[u8; WRAPPED_KEY_LEN]> {
    let ct = seal(content_key, &wrap_nonce(file_id), b"MistARCs data key v1", dek)?;
    Ok(ct.try_into().expect("key + tag"))
}

pub fn unwrap_dek(content_key: &[u8; KEY_LEN], file_id: Uuid, wrapped: &[u8; WRAPPED_KEY_LEN]) -> Result<SecretKey> {
    let plain = Zeroizing::new(open(content_key, &wrap_nonce(file_id), b"MistARCs data key v1", wrapped)?);
    Ok(Zeroizing::new(plain.as_slice().try_into().expect("key length")))
}

// ---------------------------------------------------------------------------
// segment encryption

/// Nonce of a segment. Deterministic per segment index, which is safe because
/// every file version has its own random data key.
fn segment_nonce(index: u32) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[..4].copy_from_slice(&index.to_le_bytes());
    n
}

/// Binds a segment to its file, position and the total length, so segments
/// cannot be swapped, reordered, mixed between files or truncated unnoticed.
fn segment_aad(file_id: Uuid, index: u32, count: u32, file_size: u64) -> Vec<u8> {
    let mut a = Vec::with_capacity(40);
    a.extend_from_slice(b"MistARCs segment v1");
    a.extend_from_slice(file_id.as_bytes());
    a.extend_from_slice(&index.to_le_bytes());
    a.extend_from_slice(&count.to_le_bytes());
    a.extend_from_slice(&file_size.to_le_bytes());
    a
}

pub fn encrypt_segment(dek: &[u8; KEY_LEN], file_id: Uuid, index: u32, count: u32, file_size: u64, plain: &[u8]) -> Result<Vec<u8>> {
    seal(dek, &segment_nonce(index), &segment_aad(file_id, index, count, file_size), plain)
}

pub fn decrypt_segment(dek: &[u8; KEY_LEN], file_id: Uuid, index: u32, count: u32, file_size: u64, ct: &[u8]) -> Result<Vec<u8>> {
    open(dek, &segment_nonce(index), &segment_aad(file_id, index, count, file_size), ct)
        .with_context(|| format!("segment {index} cannot be decrypted"))
}

/// Like [`encrypt_segment`], but the plaintext in `buf` is encrypted where it
/// lies (e.g. locked memory) instead of being copied first: only ciphertext
/// ever reaches other memory. `buf` holds ciphertext afterwards; the result
/// is ciphertext and tag.
pub fn encrypt_segment_in_place(dek: &[u8; KEY_LEN], file_id: Uuid, index: u32, count: u32, file_size: u64, buf: &mut [u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::AeadInOut;
    let aad = segment_aad(file_id, index, count, file_size);
    let tag = cipher(dek)
        .encrypt_inout_detached(&XNonce::from(segment_nonce(index)), &aad, (&mut *buf).into())
        .map_err(|_| anyhow!("encryption failed"))?;
    let mut ct = Vec::with_capacity(buf.len() + TAG_LEN);
    ct.extend_from_slice(buf);
    ct.extend_from_slice(&tag);
    Ok(ct)
}

/// Like [`decrypt_segment`], but into `out` (e.g. locked memory): the
/// plaintext never lies anywhere else. Returns its length.
pub fn decrypt_segment_into(dek: &[u8; KEY_LEN], file_id: Uuid, index: u32, count: u32, file_size: u64, ct: &[u8], out: &mut [u8]) -> Result<usize> {
    use chacha20poly1305::aead::AeadInOut;
    ensure!(ct.len() >= TAG_LEN, "segment {index} is too short");
    let len = ct.len() - TAG_LEN;
    ensure!(out.len() >= len, "segment {index} does not fit into {} bytes", out.len());
    out[..len].copy_from_slice(&ct[..len]);
    let tag = chacha20poly1305::Tag::try_from(&ct[len..]).map_err(|_| anyhow!("segment {index}: bad tag length"))?;
    let aad = segment_aad(file_id, index, count, file_size);
    if cipher(dek).decrypt_inout_detached(&XNonce::from(segment_nonce(index)), &aad, (&mut out[..len]).into(), &tag).is_err() {
        // nothing half decrypted stays behind
        out[..len].fill(0);
        bail!("segment {index} cannot be decrypted");
    }
    Ok(len)
}

// ---------------------------------------------------------------------------
// vault file

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    /// memory in KiB
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

impl KdfParams {
    pub fn new_random() -> Self {
        Self { algorithm: "argon2id".into(), m_kib: 64 * 1024, t: 3, p: 1, salt: hex(&random_bytes::<16>()) }
    }

    pub fn derive(&self, password: &[u8]) -> Result<SecretKey> {
        ensure!(self.algorithm == "argon2id", "unsupported key derivation '{}'", self.algorithm);
        let params = argon2::Params::new(self.m_kib, self.t, self.p, Some(KEY_LEN)).map_err(|e| anyhow!("invalid KDF parameters: {e}"))?;
        let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let salt = unhex(&self.salt)?;
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        argon.hash_password_into(password, &salt, out.as_mut()).map_err(|e| anyhow!("key derivation failed: {e}"))?;
        Ok(out)
    }
}

/// One way to open the vault. Today: a password. Planned: password +
/// hardware key (FIDO2 hmac-secret / passkey PRF), recovery code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySlot {
    /// free text chosen by the user, e.g. "main", "recovery"
    pub label: String,
    /// factors needed for this slot, today always ["password"]
    pub factors: Vec<String>,
    pub kdf: KdfParams,
    /// nonce || ciphertext of the master key
    pub wrapped_key: String,
}

const VAULT_AAD: &[u8] = b"MistARCs vault v1";

impl KeySlot {
    fn new(label: &str, password: &[u8], master: &[u8; KEY_LEN]) -> Result<Self> {
        ensure!(!password.is_empty(), "the password must not be empty");
        let kdf = KdfParams::new_random();
        let kek = kdf.derive(password)?;
        let wrapped = seal_blob(&kek, VAULT_AAD, master)?;
        Ok(Self { label: label.into(), factors: vec!["password".into()], kdf, wrapped_key: hex(&wrapped) })
    }

    fn try_unlock(&self, password: &[u8]) -> Result<SecretKey> {
        let kek = self.kdf.derive(password)?;
        let plain = Zeroizing::new(open_blob(&kek, VAULT_AAD, &unhex(&self.wrapped_key)?)?);
        let master: [u8; KEY_LEN] = plain.as_slice().try_into().context("corrupt key slot")?;
        Ok(Zeroizing::new(master))
    }
}

/// `vault.json`: key slots, each wrapping the same random master key.
/// Contains no secret in plain text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u32,
    pub slots: Vec<KeySlot>,
}

/// Result of unlocking: the keys and the slot that matched.
pub struct Unlocked {
    pub keys: Keys,
    pub slot: usize,
}

impl VaultFile {
    /// Creates a new vault with a random master key and one password slot.
    pub fn create(password: &[u8]) -> Result<(Self, Keys)> {
        let master = random_key();
        let slot = KeySlot::new("main", password, &master)?;
        Ok((Self { version: 2, slots: vec![slot] }, Keys::from_master(master)))
    }

    /// Creates a vault for an existing master key (e.g. from the remote database).
    pub fn from_master(password: &[u8], master: &[u8; KEY_LEN]) -> Result<Self> {
        Ok(Self { version: 2, slots: vec![KeySlot::new("main", password, master)?] })
    }

    /// Tries every slot with the password.
    pub fn unlock_slot(&self, password: &[u8]) -> Result<Unlocked> {
        ensure!(self.version == 2, "unsupported vault version {}", self.version);
        for (i, slot) in self.slots.iter().enumerate() {
            if let Ok(master) = slot.try_unlock(password) {
                return Ok(Unlocked { keys: Keys::from_master(master), slot: i });
            }
        }
        bail!("wrong password")
    }

    pub fn unlock(&self, password: &[u8]) -> Result<Keys> {
        Ok(self.unlock_slot(password)?.keys)
    }

    /// Re-wraps the master key of the slot opened by `old` with `new`.
    pub fn change_password(&self, old: &[u8], new: &[u8]) -> Result<Self> {
        let u = self.unlock_slot(old)?;
        let mut v = self.clone();
        let label = v.slots[u.slot].label.clone();
        v.slots[u.slot] = KeySlot::new(&label, new, u.keys.master())?;
        Ok(v)
    }

    /// Adds a password slot (e.g. a recovery passphrase). Needs an open vault.
    pub fn add_slot(&self, keys: &Keys, label: &str, password: &[u8]) -> Result<Self> {
        ensure!(!self.slots.iter().any(|s| s.label == label), "a slot named '{label}' already exists");
        let mut v = self.clone();
        v.slots.push(KeySlot::new(label, password, keys.master())?);
        Ok(v)
    }

    pub fn remove_slot(&self, label: &str) -> Result<Self> {
        ensure!(self.slots.len() > 1, "the last key slot cannot be removed");
        let mut v = self.clone();
        let before = v.slots.len();
        v.slots.retain(|s| s.label != label);
        ensure!(v.slots.len() < before, "no slot named '{label}'");
        Ok(v)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path).with_context(|| format!("no vault at {} (run `mistarcs init`)", path.display()))?;
        serde_json::from_slice(&raw).context("corrupt or outdated vault file")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// hex helpers

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("invalid hex string");
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("invalid hex string")).collect()
}

pub fn unhex_key(s: &str) -> Result<SecretKey> {
    let v = Zeroizing::new(unhex(s)?);
    let k: [u8; KEY_LEN] = v.as_slice().try_into().context("invalid key length")?;
    Ok(Zeroizing::new(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_segment_decrypts_into_a_given_buffer() {
        let dek = random_key();
        let id = Uuid::new_v4();
        let plain = b"plaintext that must only appear in the arena".to_vec();
        let ct = encrypt_segment(&dek, id, 3, 9, 1000, &plain).unwrap();
        let mut arena = vec![0u8; 64];
        let n = decrypt_segment_into(&dek, id, 3, 9, 1000, &ct, &mut arena).unwrap();
        assert_eq!(&arena[..n], &plain[..]);
        // another position or file: refused, nothing left in the buffer
        let mut arena = vec![0u8; 64];
        assert!(decrypt_segment_into(&dek, id, 4, 9, 1000, &ct, &mut arena).is_err());
        assert!(arena.iter().all(|b| *b == 0));
        assert!(decrypt_segment_into(&dek, id, 3, 9, 1000, &ct, &mut [0u8; 8]).is_err(), "too small");
        // encrypting in place gives the same ciphertext as the copying way
        let mut buf = plain.clone();
        assert_eq!(encrypt_segment_in_place(&dek, id, 3, 9, 1000, &mut buf).unwrap(), ct);
        assert_ne!(buf, plain, "the buffer holds ciphertext afterwards");
    }

    #[test]
    fn vault_roundtrip_and_password_change() {
        let (vault, keys) = VaultFile::create(b"correct horse").unwrap();
        assert!(vault.unlock(b"wrong").is_err());
        let again = vault.unlock(b"correct horse").unwrap();
        assert_eq!(keys.master(), again.master());
        let changed = vault.change_password(b"correct horse", b"battery staple").unwrap();
        assert!(changed.unlock(b"correct horse").is_err());
        assert_eq!(changed.unlock(b"battery staple").unwrap().master(), keys.master());
    }

    #[test]
    fn slots() {
        let (vault, keys) = VaultFile::create(b"main password").unwrap();
        let v = vault.add_slot(&keys, "recovery", b"recovery words").unwrap();
        assert_eq!(v.unlock_slot(b"recovery words").unwrap().slot, 1);
        assert_eq!(v.unlock(b"recovery words").unwrap().master(), keys.master());
        let v = v.remove_slot("main").unwrap();
        assert!(v.unlock(b"main password").is_err());
        assert!(v.remove_slot("recovery").is_err(), "last slot must stay");
    }

    #[test]
    fn dek_wrapping() {
        let content = random_key();
        let dek = random_key();
        let id = Uuid::new_v4();
        let w = wrap_dek(&content, id, &dek).unwrap();
        assert_eq!(*unwrap_dek(&content, id, &w).unwrap(), *dek);
        assert!(unwrap_dek(&random_key(), id, &w).is_err());
        assert!(unwrap_dek(&content, Uuid::new_v4(), &w).is_err());
    }

    #[test]
    fn segment_binding() {
        let dek = random_key();
        let id = Uuid::new_v4();
        let ct = encrypt_segment(&dek, id, 2, 5, 1000, b"secret").unwrap();
        assert_eq!(decrypt_segment(&dek, id, 2, 5, 1000, &ct).unwrap(), b"secret");
        // wrong position, count, size or file must fail
        assert!(decrypt_segment(&dek, id, 3, 5, 1000, &ct).is_err());
        assert!(decrypt_segment(&dek, id, 2, 4, 1000, &ct).is_err());
        assert!(decrypt_segment(&dek, id, 2, 5, 999, &ct).is_err());
        assert!(decrypt_segment(&dek, Uuid::new_v4(), 2, 5, 1000, &ct).is_err());
    }
}
