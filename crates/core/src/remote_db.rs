//! The wandering database: catalog + master key, stored erasure coded on the
//! nodes, findable with nothing but the master password and a codeword.
//!
//! ```text
//! root = Argon2id(password, salt = BLAKE3(second factor))     (no file needed)
//! second factor: a codeword, or the 20-byte answer of a hardware key
//! (HMAC-SHA1 challenge-response) to a challenge derived from the password
//! every write picks a random slot c in 0..1024 and a random set of the
//! nodes released for the database; fragment i of slot c is named
//!     UUIDv4(BLAKE3-derive(root, "name", c, i))
//! and encrypted with keys derived from (root, c).
//! ```
//!
//! - Names are ordinary random-looking v4 UUIDs, like every data fragment.
//! - Fragments use the normal fragment format; the header is encrypted with a
//!   slot key, so they are indistinguishable from data fragments.
//! - Every write moves the database to a new slot and new nodes, then deletes
//!   the old version: an observer sees ordinary fragment churn, not one file
//!   that is rewritten again and again.
//! - To find it, the client lists the released nodes and looks for the 1024 x n
//!   possible names (local hashing only). If several versions are found (a
//!   node was unreachable during cleanup), the highest generation wins and the
//!   others are deleted.
//! - Nodes released for the database must support listing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::codec::{decode_segment, encode_segment, validate_params};
use crate::crypto::{KEY_LEN, KdfParams, SecretKey, WRAPPED_KEY_LEN, hex, open_blob, random_bytes, seal_blob};
use crate::engine::Node;
use crate::format::{FragmentHeader, build_fragment, parse_fragment};
use crate::manifest::FileManifest;
use crate::vfs::Tree;

/// Number of possible locations per database.
pub const SLOTS: u16 = 1024;
const DB_AAD: &[u8] = b"MistARCs remote db v1";
/// The in-use marker: valid this long after its last renewal, so a crash or
/// a lost connection locks nobody out for longer.
pub const LOCK_TTL_SECS: u64 = 120;
/// A held marker is renewed this often.
pub const LOCK_RENEW_SECS: u64 = 30;
const LOCK_AAD: &[u8] = b"MistARCs remote db lock v1";

/// Locates the database: derived from master password and second factor.
#[derive(Clone)]
pub struct DbLocator {
    root: SecretKey,
}

/// The second part of the database password.
pub enum SecondFactor<'a> {
    /// something you know
    Codeword(&'a str),
    /// the answer of a hardware key (YubiKey HMAC-SHA1 challenge-response)
    /// to [`DbLocator::hardware_challenge`]
    Hardware(&'a [u8]),
}

impl DbLocator {
    /// The derived root, to keep it sealed on this computer (local mode:
    /// the database mirror is written without asking the second factor).
    pub fn root(&self) -> &SecretKey {
        &self.root
    }

    /// A locator from a root kept with [`DbLocator::root`].
    pub fn from_root(root: SecretKey) -> Self {
        Self { root }
    }

    /// Password + codeword.
    pub fn derive(password: &[u8], codeword: &str) -> Result<Self> {
        Self::derive_with(password, SecondFactor::Codeword(codeword))
    }

    /// The challenge for a hardware key: 64 bytes from the password, so a
    /// stolen key alone gives nothing (every password guess needs a touch).
    pub fn hardware_challenge(password: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        blake3::Hasher::new_derive_key("MistARCs remote db hardware challenge v1").update(password).finalize_xof().fill(&mut out);
        out
    }

    /// Argon2id with fixed parameters (there is no file to store them in).
    pub fn derive_with(password: &[u8], factor: SecondFactor) -> Result<Self> {
        ensure!(!password.is_empty(), "the password must not be empty");
        let salt = match factor {
            SecondFactor::Codeword(codeword) => {
                let codeword = codeword.trim();
                ensure!(!codeword.is_empty(), "the codeword must not be empty");
                blake3::derive_key("MistARCs remote db salt v1", codeword.as_bytes())
            }
            SecondFactor::Hardware(response) => {
                ensure!(response.len() >= 16, "the hardware key's answer is too short");
                blake3::derive_key("MistARCs remote db salt hardware v1", response)
            }
        };
        let kdf = KdfParams { algorithm: "argon2id".into(), m_kib: 64 * 1024, t: 3, p: 1, salt: hex(&salt[..16]) };
        Ok(Self { root: kdf.derive(password)? })
    }

    fn sub(&self, purpose: &str, slot: u16, extra: u16) -> [u8; 32] {
        let mut input = Zeroizing::new(Vec::with_capacity(KEY_LEN + 4));
        input.extend_from_slice(self.root.as_ref());
        input.extend_from_slice(&slot.to_le_bytes());
        input.extend_from_slice(&extra.to_le_bytes());
        blake3::derive_key(&format!("MistARCs remote db v1 {purpose}"), &input)
    }

    /// Object name of fragment `shard` in `slot`: a valid random-looking UUIDv4.
    pub fn name(&self, slot: u16, shard: u16) -> String {
        let d = self.sub("name", slot, shard);
        uuid::Builder::from_random_bytes(d[..16].try_into().expect("16 bytes")).into_uuid().to_string()
    }

    fn file_id(&self, slot: u16) -> Uuid {
        let d = self.sub("file id", slot, 0);
        uuid::Builder::from_random_bytes(d[..16].try_into().expect("16 bytes")).into_uuid()
    }

    fn data_key(&self, slot: u16) -> SecretKey {
        Zeroizing::new(self.sub("data key", slot, 0))
    }

    fn header_key(&self, slot: u16) -> SecretKey {
        Zeroizing::new(self.sub("header key", slot, 0))
    }

    /// Object name of the in-use marker (random-looking like every other).
    pub fn lock_name(&self) -> String {
        let d = self.sub("lock name", 0, 0);
        uuid::Builder::from_random_bytes(d[..16].try_into().expect("16 bytes")).into_uuid().to_string()
    }

    fn lock_key(&self) -> SecretKey {
        Zeroizing::new(self.sub("lock key", 0, 0))
    }

    /// The key of a node file kept outside the computer (privacy and remote
    /// mode): from the same password and second factor as the database, so
    /// it opens before the database is found.
    pub fn node_file_key(&self) -> SecretKey {
        Zeroizing::new(self.sub("node file", 0, 0))
    }
}

/// Contents of the database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDb {
    pub version: u32,
    /// increases with every write; the highest version found wins
    pub generation: u64,
    pub written_unix: u64,
    /// master key of the vault, hex
    pub master_key: String,
    /// format version 1 only (a flat list path -> manifest); converted into
    /// `tree` when read. Left out when written, so older programs refuse a
    /// version 2 database instead of seeing it empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, FileManifest>,
    /// the virtual file system (format version 2)
    #[serde(default)]
    pub tree: Tree,
    /// privacy mode: the nodes with their options and secrets (`kind` among
    /// them), carried when the database is stored on the storages, so a lost
    /// node file can be rebuilt from it
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nodes: BTreeMap<String, BTreeMap<String, String>>,
    /// privacy mode: the stick file's settings (TOML), carried with the nodes
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
    /// privacy mode: the stick key (hex) of this database's decoy, so the
    /// real database can keep the decoy in step; a decoy knows nothing of it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<String>,
    /// what the conversion from version 1 had to change
    #[serde(skip)]
    pub notes: Vec<String>,
}

impl RemoteDb {
    pub fn new(master_key: &[u8; KEY_LEN], tree: Tree, generation: u64) -> Self {
        Self {
            version: 2,
            generation,
            written_unix: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            master_key: hex(master_key),
            files: BTreeMap::new(),
            tree,
            nodes: BTreeMap::new(),
            settings: None,
            decoy: None,
            notes: Vec::new(),
        }
    }

    /// The database as JSON (the stick file of privacy mode keeps it so).
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// A database read from JSON, brought to the current format.
    pub fn from_json(text: &str) -> Result<Self> {
        serde_json::from_str::<Self>(text).context("corrupt database")?.upgraded()
    }

    /// Brings a database just read to the current format.
    fn upgraded(mut self) -> Result<Self> {
        ensure!(self.version <= 2, "the database was written by a newer MistARCs (format {}); update the program", self.version);
        if self.version < 2 {
            let (tree, notes) = Tree::from_files(std::mem::take(&mut self.files));
            self.tree = tree;
            self.notes = notes;
            self.version = 2;
        } else {
            self.tree = std::mem::take(&mut self.tree).reindexed();
        }
        Ok(self)
    }
}

/// Where a version of the database was found.
#[derive(Debug, Clone)]
pub struct DbVersion {
    pub slot: u16,
    pub generation: Option<u64>,
    /// (node name, object name)
    pub objects: Vec<(String, String)>,
}

#[derive(Debug)]
pub struct Located {
    pub db: RemoteDb,
    pub current: DbVersion,
    /// older or unreadable versions (to clean up)
    pub stale: Vec<DbVersion>,
    /// nodes that could not be listed
    pub unreachable: Vec<String>,
}

/// The in-use marker of the database: set while a client writes, so a
/// second client does not start writing at the same time. Encrypted; only
/// a random session id and times.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbLock {
    pub session: String,
    pub since_unix: u64,
    pub renewed_unix: u64,
}

impl DbLock {
    pub fn new(now: u64) -> Self {
        Self { session: hex(&random_bytes::<16>()), since_unix: now, renewed_unix: now }
    }

    /// Still valid: renewed within [`LOCK_TTL_SECS`].
    pub fn is_fresh(&self, now: u64) -> bool {
        now.saturating_sub(self.renewed_unix) < LOCK_TTL_SECS
    }
}

/// The freshest in-use marker on the database's nodes, if any can be read.
pub async fn read_lock(locator: &DbLocator, nodes: &[Arc<Node>]) -> Option<DbLock> {
    let (name, key) = (locator.lock_name(), locator.lock_key());
    let read = join_all(nodes.iter().map(|n| {
        let name = name.clone();
        async move { n.backend.get(&name).await.ok() }
    }))
    .await;
    read.into_iter()
        .flatten()
        .filter_map(|blob| open_blob(&key, LOCK_AAD, &blob).ok())
        .filter_map(|plain| serde_json::from_slice::<DbLock>(&plain).ok())
        .max_by_key(|l| l.renewed_unix)
}

/// Writes the marker to every database node (the old one first removed, so
/// storages that keep several objects of one name hold only one). At least
/// one node must take it.
pub async fn write_lock(locator: &DbLocator, nodes: &[Arc<Node>], lock: &DbLock) -> Result<()> {
    let name = locator.lock_name();
    let blob = Bytes::from(seal_blob(&locator.lock_key(), LOCK_AAD, &serde_json::to_vec(lock)?)?);
    let written = join_all(nodes.iter().map(|n| {
        let (name, blob) = (name.clone(), blob.clone());
        async move {
            let _ = n.backend.delete(&name).await;
            n.backend.put(&name, blob).await
        }
    }))
    .await;
    ensure!(written.iter().any(|r| r.is_ok()), "the in-use marker could not be written to any database node");
    Ok(())
}

/// Removes the marker from every database node (best effort; it expires anyway).
pub async fn clear_lock(locator: &DbLocator, nodes: &[Arc<Node>]) {
    let name = locator.lock_name();
    join_all(nodes.iter().map(|n| {
        let name = name.clone();
        async move { n.backend.delete(&name).await }
    }))
    .await;
}

/// Searches the released nodes for the database.
pub async fn locate(locator: &DbLocator, nodes: &[Arc<Node>]) -> Result<Option<Located>> {
    Ok(search(locator, nodes).await?.0)
}

/// Like [`locate`], and also the nodes that could not be listed when
/// nothing was found (so "none found" can be told from "not reachable").
pub async fn search(locator: &DbLocator, nodes: &[Arc<Node>]) -> Result<(Option<Located>, Vec<String>)> {
    // 1. list all released nodes
    let listings = join_all(nodes.iter().map(|n| async move { (n.clone(), n.backend.list().await) })).await;
    let mut unreachable = Vec::new();
    let mut listed: Vec<(Arc<Node>, HashSet<String>)> = Vec::new();
    for (node, r) in listings {
        match r {
            Ok(names) => listed.push((node, names.into_iter().collect())),
            Err(_) => unreachable.push(node.name.clone()),
        }
    }

    // 2. compute all possible names and look them up (local work only)
    // at least 16 shard numbers: with only some of the nodes known (a node
    // file rebuilt after a loss) a fragment may carry a number above their count
    let max_shards = nodes.len().clamp(16, 255) as u16;
    let mut found: BTreeMap<u16, Vec<(Arc<Node>, u16, String)>> = BTreeMap::new();
    for slot in 0..SLOTS {
        for shard in 0..max_shards {
            let name = locator.name(slot, shard);
            for (node, set) in &listed {
                if set.contains(&name) {
                    found.entry(slot).or_default().push((node.clone(), shard, name.clone()));
                }
            }
        }
    }

    // 3. read every version found, keep the newest
    let mut versions: Vec<(DbVersion, Option<RemoteDb>)> = Vec::new();
    for (slot, objects) in found {
        let db = read_version(locator, slot, &objects).await.ok();
        let version = DbVersion {
            slot,
            generation: db.as_ref().map(|d| d.generation),
            objects: objects.iter().map(|(n, _, name)| (n.name.clone(), name.clone())).collect(),
        };
        versions.push((version, db));
    }
    versions.sort_by_key(|(v, _)| std::cmp::Reverse(v.generation));
    let mut iter = versions.into_iter();
    let Some((current, Some(db))) = iter.next() else {
        return Ok((None, unreachable));
    };
    let stale = iter.map(|(v, _)| v).collect();
    Ok((Some(Located { db, current, stale, unreachable: unreachable.clone() }), unreachable))
}

async fn read_version(locator: &DbLocator, slot: u16, objects: &[(Arc<Node>, u16, String)]) -> Result<RemoteDb> {
    let header_key = locator.header_key(slot);
    let file_id = locator.file_id(slot);
    let fetched = join_all(objects.iter().map(|(node, _, name)| async move { node.get(name, None).await })).await;

    let mut slots: Vec<Option<Vec<u8>>> = Vec::new();
    let mut meta: Option<(usize, usize, usize)> = None; // (k, n, blob length)
    for data in fetched.into_iter().flatten() {
        let Ok((h, payload)) = parse_fragment(&header_key, &data) else { continue };
        if h.file_id != file_id {
            continue;
        }
        let (k, n) = (h.k as usize, h.n as usize);
        if slots.is_empty() {
            slots = vec![None; n];
            meta = Some((k, n, h.segment_len as usize));
        }
        if (h.shard_index as usize) < slots.len() {
            slots[h.shard_index as usize] = Some(payload.to_vec());
        }
    }
    let (k, n, len) = meta.context("no readable database fragment")?;
    let blob = decode_segment(&slots, k, n, len)?;
    let plain = Zeroizing::new(open_blob(&locator.data_key(slot), DB_AAD, &blob)?);
    // upgraded() refuses newer formats and brings older ones to the current one
    serde_json::from_slice::<RemoteDb>(&plain).context("corrupt database")?.upgraded()
}

/// Writes the database to a new random slot on `targets` (k of n), verifies
/// it and returns the written version. `avoid` are the slots of versions
/// that exist (they are deleted afterwards, so the new one must not share
/// their names).
/// The plaintext length that makes every database fragment exactly `object`
/// bytes (header included) when split into `k`: the fragments then look like
/// containers. None if the database is larger already.
pub fn padded_len(plain: usize, object: usize, k: usize) -> Option<usize> {
    let shard = object.checked_sub(crate::format::HEADER_LEN)? & !1; // shards are even
    let blob = shard.checked_mul(k)?;
    let want = blob.checked_sub(crate::crypto::NONCE_LEN + crate::crypto::TAG_LEN)?;
    (want >= plain).then_some(want)
}

/// Writes a new version of the database. `pad_to`: in privacy mode every
/// fragment is filled up to the container size (with spaces inside the
/// encrypted JSON), so it cannot be told apart from a container.
/// A fragment whose target refuses it goes to one of `spares` (other nodes
/// released for the database) instead: its name does not depend on the
/// node, and the database is found by listing all released nodes.
pub async fn write(
    locator: &DbLocator,
    db: &RemoteDb,
    targets: &[Arc<Node>],
    spares: &[Arc<Node>],
    k: usize,
    avoid: &[u16],
    pad_to: Option<usize>,
) -> Result<DbVersion> {
    let n = targets.len();
    validate_params(k, n)?;
    ensure!(avoid.len() < SLOTS as usize, "no free database slot");
    let slot = loop {
        let s = u16::from_le_bytes(random_bytes::<2>()) % SLOTS;
        if !avoid.contains(&s) {
            break s;
        }
    };
    let mut plain = Zeroizing::new(serde_json::to_vec(db)?);
    if let Some(cap) = pad_to {
        // as large as a container on every target (a storage may allow less)
        let object = targets.iter().chain(spares).filter_map(|t| t.backend.capabilities().max_object_size).fold(cap as u64, u64::min) as usize;
        if let Some(len) = padded_len(plain.len(), object, k) {
            plain.resize(len, b' '); // JSON allows trailing whitespace
        }
    }
    let blob = seal_blob(&locator.data_key(slot), DB_AAD, &plain)?;
    let shards = encode_segment(&blob, k, n)?;
    let header_key = locator.header_key(slot);
    let file_id = locator.file_id(slot);

    let pool = std::sync::Mutex::new(spares.iter().filter(|s| !targets.iter().any(|t| t.name == s.name)).cloned().collect::<Vec<_>>());
    let pool = &pool;
    let uploads = shards.iter().enumerate().map(|(i, payload)| {
        let node = targets[i].clone();
        let name = locator.name(slot, i as u16);
        let header = FragmentHeader {
            flags: 0,
            file_id,
            segment_index: 0,
            segment_count: 1,
            shard_index: i as u16,
            k: k as u16,
            n: n as u16,
            segment_len: blob.len() as u32,
            shard_len: payload.len() as u32,
            file_size: blob.len() as u64,
            payload_hash: *blake3::hash(payload).as_bytes(),
            // filler so the header looks like a data fragment header
            wrapped_dek: random_bytes::<WRAPPED_KEY_LEN>(),
        };
        let frag = build_fragment(&header_key, &header, payload);
        async move {
            let frag = Bytes::from(frag?);
            let mut node = node;
            let mut refused = Vec::new();
            loop {
                match store_fragment(&node, &name, frag.clone()).await {
                    Ok(()) => return Ok::<_, anyhow::Error>((node.name.clone(), name)),
                    Err(e) => {
                        refused.push(format!("{e:#}"));
                        let spare = pool.lock().unwrap_or_else(|e| e.into_inner()).pop();
                        match spare {
                            Some(s) => node = s,
                            None => bail!("{}", refused.join("; ")),
                        }
                    }
                }
            }
        }
    });
    let results = join_all(uploads).await;
    let mut written = Vec::new();
    let mut errors = Vec::new();
    for r in results {
        match r {
            Ok(o) => written.push(o),
            Err(e) => errors.push(format!("{e:#}")),
        }
    }
    if !errors.is_empty() {
        // incomplete write: remove what was written, keep the old version
        let by_name: HashMap<&str, &Arc<Node>> = targets.iter().chain(spares).map(|n| (n.name.as_str(), n)).collect();
        for (node, name) in &written {
            if let Some(n) = by_name.get(node.as_str()) {
                let _ = n.delete(name, None).await;
            }
        }
        bail!("database write failed, previous version kept: {}", errors.join("; "));
    }
    Ok(DbVersion { slot, generation: Some(db.generation), objects: written })
}

/// Stores one database fragment by its name and checks it is there.
async fn store_fragment(node: &Arc<Node>, name: &str, frag: Bytes) -> Result<()> {
    let stored = node.put(name, frag).await.with_context(|| format!("node '{}'", node.name))?;
    // the database is found by its names, never by a hint
    ensure!(stored.locator == name, "node '{}' cannot store objects by name (not usable for the database)", node.name);
    if !node.exists(name, None).await.unwrap_or(false) {
        let _ = node.delete(name, None).await;
        bail!("node '{}': database fragment not visible after upload", node.name);
    }
    Ok(())
}

/// Deletes the objects of old versions (best effort). Returns failures.
pub async fn delete_version(version: &DbVersion, nodes: &[Arc<Node>]) -> usize {
    let by_name: HashMap<&str, &Arc<Node>> = nodes.iter().map(|n| (n.name.as_str(), n)).collect();
    let mut failed = 0;
    for (node, name) in &version.objects {
        match by_name.get(node.as_str()) {
            Some(n) if n.delete(name, None).await.is_ok() => {}
            _ => failed += 1,
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_factors() {
        let a = DbLocator::derive(b"pw", "alpha").unwrap();
        let b = DbLocator::derive_with(b"pw", SecondFactor::Codeword(" alpha ")).unwrap();
        assert_eq!(a.name(1, 0), b.name(1, 0), "codeword derivation unchanged");
        let h = DbLocator::derive_with(b"pw", SecondFactor::Hardware(&[7; 20])).unwrap();
        assert_ne!(a.name(1, 0), h.name(1, 0));
        assert!(DbLocator::derive_with(b"pw", SecondFactor::Hardware(&[7; 4])).is_err());
        assert_ne!(DbLocator::hardware_challenge(b"pw"), DbLocator::hardware_challenge(b"pw2"));
    }

    #[test]
    fn names_are_v4_uuids_and_depend_on_codeword() {
        let a = DbLocator::derive(b"pw", "alpha").unwrap();
        let b = DbLocator::derive(b"pw", "beta").unwrap();
        let name = a.name(5, 0);
        let u = Uuid::parse_str(&name).unwrap();
        assert_eq!(u.get_version_num(), 4);
        assert_ne!(name, a.name(5, 1));
        assert_ne!(name, a.name(6, 0));
        assert_ne!(name, b.name(5, 0));
        assert_eq!(name, DbLocator::derive(b"pw", " alpha ").unwrap().name(5, 0), "codeword is trimmed");
    }
    /// Keeps objects by name in memory and can list them.
    #[derive(Default)]
    struct Listed(std::sync::Mutex<HashMap<String, Bytes>>);

    #[async_trait::async_trait]
    impl crate::backend::Backend for Listed {
        fn kind(&self) -> &'static str {
            "listed"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { can_list: true, ..Default::default() }
        }
        async fn put(&self, key: &str, data: Bytes) -> Result<String> {
            self.0.lock().unwrap().insert(key.to_string(), data);
            Ok(key.to_string())
        }
        async fn get(&self, locator: &str) -> Result<Bytes> {
            self.0.lock().unwrap().get(locator).cloned().context("missing")
        }
        async fn exists(&self, locator: &str) -> Result<bool> {
            Ok(self.0.lock().unwrap().contains_key(locator))
        }
        async fn delete(&self, locator: &str) -> Result<()> {
            self.0.lock().unwrap().remove(locator);
            Ok(())
        }
        async fn list(&self) -> Result<Vec<String>> {
            Ok(self.0.lock().unwrap().keys().cloned().collect())
        }
    }

    #[tokio::test]
    async fn a_written_database_is_found_again() {
        let nodes: Vec<Arc<Node>> = (0..4).map(|i| Arc::new(Node::new(format!("n{i}"), Arc::new(Listed::default())))).collect();
        let locator = DbLocator::derive(b"pw", "alpha").unwrap();
        let mut tree = Tree::default();
        tree.mkdir("/docs", true).unwrap();
        let db = RemoteDb::new(&[7; KEY_LEN], tree, 3);
        write(&locator, &db, &nodes, &[], 2, &[], None).await.unwrap();
        let found = locate(&locator, &nodes).await.unwrap().expect("the database is found");
        assert_eq!(found.db.generation, 3);
        assert!(found.db.tree.is_dir("/docs"));
        // another codeword finds nothing
        assert!(locate(&DbLocator::derive(b"pw", "beta").unwrap(), &nodes).await.unwrap().is_none());
    }

    /// Refuses every write.
    struct Refusing;

    #[async_trait::async_trait]
    impl crate::backend::Backend for Refusing {
        fn kind(&self) -> &'static str {
            "refusing"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { can_list: true, ..Default::default() }
        }
        async fn put(&self, _key: &str, _data: Bytes) -> Result<String> {
            bail!("403 AccessDenied")
        }
        async fn get(&self, _locator: &str) -> Result<Bytes> {
            bail!("missing")
        }
        async fn exists(&self, _locator: &str) -> Result<bool> {
            Ok(false)
        }
        async fn delete(&self, _locator: &str) -> Result<()> {
            Ok(())
        }
        async fn list(&self) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn a_refusing_node_hands_its_database_fragment_to_a_spare() {
        let mut all: Vec<Arc<Node>> = (0..3).map(|i| Arc::new(Node::new(format!("n{i}"), Arc::new(Listed::default())))).collect();
        all.insert(1, Arc::new(Node::new("bad", Arc::new(Refusing))));
        let targets: Vec<Arc<Node>> = all[..3].to_vec(); // n0, bad, n1
        let locator = DbLocator::derive(b"pw", "alpha").unwrap();
        let db = RemoteDb::new(&[7; KEY_LEN], Tree::default(), 4);
        let written = write(&locator, &db, &targets, &all, 2, &[], None).await.unwrap();
        let on: Vec<&str> = written.objects.iter().map(|(n, _)| n.as_str()).collect();
        assert!(on.contains(&"n2") && !on.contains(&"bad"), "the spare took the refused fragment: {on:?}");
        assert_eq!(locate(&locator, &all).await.unwrap().expect("found").db.generation, 4);
        // without a spare the write fails and leaves nothing behind
        let e = write(&locator, &db, &targets, &[], 2, &[], None).await.unwrap_err();
        assert!(format!("{e:#}").contains("previous version kept"), "{e:#}");
    }

    #[tokio::test]
    async fn in_privacy_mode_database_fragments_are_as_large_as_containers() {
        let stores: Vec<Arc<Listed>> = (0..4).map(|_| Arc::new(Listed::default())).collect();
        let nodes: Vec<Arc<Node>> = stores.iter().enumerate().map(|(i, s)| Arc::new(Node::new(format!("n{i}"), s.clone()))).collect();
        let locator = DbLocator::derive(b"pw", "alpha").unwrap();
        let mut tree = Tree::default();
        tree.mkdir("/docs", true).unwrap();
        let db = RemoteDb::new(&[7; KEY_LEN], tree, 5);
        let capacity = 256 * 1024;
        write(&locator, &db, &nodes, &[], 2, &[], Some(capacity)).await.unwrap();
        for s in &stores {
            let objects = s.0.lock().unwrap();
            assert_eq!(objects.len(), 1);
            assert_eq!(objects.values().next().unwrap().len(), capacity, "a database fragment looks like a container");
        }
        let found = locate(&locator, &nodes).await.unwrap().expect("the padded database is read");
        assert_eq!(found.db.generation, 5);
        assert!(found.db.tree.is_dir("/docs"));
    }

    #[test]
    fn padding_fits_the_fragments_exactly() {
        let (object, k) = (4 * 1024 * 1024, 3);
        let len = padded_len(1000, object, k).unwrap();
        let blob = len + crate::crypto::NONCE_LEN + crate::crypto::TAG_LEN;
        assert_eq!(crate::codec::shard_len(blob, k) + crate::format::HEADER_LEN, object);
        assert_eq!(padded_len(20 * 1024 * 1024, object, k), None, "a database larger than that stays as it is");
    }

    #[tokio::test]
    async fn the_in_use_marker_is_read_written_and_expires() {
        let stores: Vec<Arc<Listed>> = (0..3).map(|_| Arc::new(Listed::default())).collect();
        let nodes: Vec<Arc<Node>> = stores.iter().enumerate().map(|(i, s)| Arc::new(Node::new(format!("n{i}"), s.clone()))).collect();
        let locator = DbLocator::derive(b"pw", "alpha").unwrap();
        assert!(read_lock(&locator, &nodes).await.is_none(), "no marker yet");

        let mut lock = DbLock::new(1_000);
        write_lock(&locator, &nodes, &lock).await.unwrap();
        assert_eq!(read_lock(&locator, &nodes).await, Some(lock.clone()));
        // one object of a random-looking name per node, nothing readable in it
        for s in &stores {
            let objects = s.0.lock().unwrap();
            assert_eq!(objects.keys().cloned().collect::<Vec<_>>(), vec![locator.lock_name()]);
            assert!(!objects.values().next().unwrap().windows(lock.session.len()).any(|w| w == lock.session.as_bytes()));
        }
        assert_eq!(Uuid::parse_str(&locator.lock_name()).unwrap().get_version_num(), 4);
        // another codeword neither reads nor finds it
        assert!(read_lock(&DbLocator::derive(b"pw", "beta").unwrap(), &nodes).await.is_none());

        // valid for LOCK_TTL_SECS after the last renewal
        assert!(lock.is_fresh(1_000 + LOCK_TTL_SECS - 1) && !lock.is_fresh(1_000 + LOCK_TTL_SECS));
        lock.renewed_unix = 1_100;
        write_lock(&locator, &nodes, &lock).await.unwrap();
        assert_eq!(read_lock(&locator, &nodes).await.unwrap().renewed_unix, 1_100);
        assert!(stores.iter().all(|s| s.0.lock().unwrap().len() == 1), "renewing keeps one object");

        // cleared everywhere
        clear_lock(&locator, &nodes).await;
        assert!(read_lock(&locator, &nodes).await.is_none());
        assert!(stores.iter().all(|s| s.0.lock().unwrap().is_empty()));
    }

    #[test]
    fn version_1_database_is_converted() {
        let m = r#"{"file_id":"6f9619ff-8b86-d011-b42d-00c04fc964ff","path":"/docs/a.pdf","size":3,"hash":"h","k":1,"n":2,"segment_size":4,"dek":"d","created_unix":7,"segments":[]}"#;
        let v1 = format!(r#"{{"version":1,"generation":4,"written_unix":9,"master_key":"00","files":{{"/docs/a.pdf":{m}}}}}"#);
        let db = serde_json::from_str::<RemoteDb>(&v1).unwrap().upgraded().unwrap();
        assert_eq!(db.version, 2);
        assert!(db.tree.is_dir("/docs") && db.tree.is_file("/docs/a.pdf"));
        assert_eq!(db.tree.manifest("/docs/a.pdf").unwrap().size, 3);
        // written as version 2: no `files`, so older programs refuse it
        let back = serde_json::to_string(&db).unwrap();
        let top: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert!(top.get("files").is_none() && top.get("tree").is_some());
        let again = serde_json::from_str::<RemoteDb>(&back).unwrap().upgraded().unwrap();
        assert!(again.tree.is_file("/docs/a.pdf"));
        // a newer format is refused
        let v9 = v1.replace(r#""version":1"#, r#""version":9"#);
        assert!(serde_json::from_str::<RemoteDb>(&v9).unwrap().upgraded().is_err());
    }
}
