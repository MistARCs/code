//! The virtual file system: directories, entries and contents.
//!
//! An **entry** is a name in a directory with an attribute and times; it
//! points to a **content** (segments, fragments, data key, hash). Several
//! entries may share one content (`cp`, deduplication): the content and its
//! fragments go only when no entry refers to it any more. Editing an entry
//! gives it new content; the other entries keep the old one (copy on write).
//!
//! Paths are absolute, `/`-separated, without a trailing slash; `/` is the
//! root directory and always exists. Every parent of an entry exists as a
//! directory.

use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::manifest::FileManifest;

/// Normalizes a virtual path: forward slashes, leading slash, no trailing slash.
pub fn normalize_path(p: &str) -> String {
    let parts: Vec<&str> = p.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect();
    format!("/{}", parts.join("/"))
}

/// The directory a normalized path lies in (`None` for the root).
pub fn parent(path: &str) -> Option<&str> {
    if path == "/" {
        return None;
    }
    Some(match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    })
}

/// The last component of a normalized path (empty for the root).
pub fn name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

/// Whether `path` is `dir` itself or lies below it.
pub fn is_within(path: &str, dir: &str) -> bool {
    dir == "/" || path == dir || path.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/'))
}

/// Resolves `input` against the current directory `cwd`: absolute paths stay,
/// relative ones are joined; `.` and `..` are applied (`..` stops at the root).
pub fn resolve(cwd: &str, input: &str) -> String {
    let joined = if input.starts_with(['/', '\\']) { input.to_string() } else { format!("{cwd}/{input}") };
    let mut parts: Vec<&str> = Vec::new();
    for p in joined.split(['/', '\\']) {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

/// `path` with `name` appended.
pub fn join(path: &str, name: &str) -> String {
    if path == "/" { format!("/{name}") } else { format!("{path}/{name}") }
}

pub fn has_wildcards(s: &str) -> bool {
    s.contains(['*', '?'])
}

/// Matches a name against a pattern: `*` any run of characters, `?` exactly one.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------------------------------------------------------------- attributes

/// What may happen to an entry's content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Access {
    /// may be overwritten with newer versions (default)
    #[default]
    #[serde(rename = "rw")]
    ReadWrite,
    /// read-only: no overwrite; rename, move and delete stay possible
    #[serde(rename = "r")]
    ReadOnly,
}

/// Immutable: no overwrite, move or delete (not even by `rm -rf /`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Immutable {
    /// afterwards the entry falls back to its access attribute
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_unix: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attr {
    #[serde(default)]
    pub access: Access,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutable: Option<Immutable>,
}

impl Attr {
    /// Immutable right now (an expired date no longer counts).
    pub fn is_immutable(&self, now: u64) -> bool {
        self.immutable.is_some_and(|i| i.until_unix.is_none_or(|u| now < u))
    }

    /// Short form for listings: `i`, `r` or `rw`.
    pub fn label(&self, now: u64) -> &'static str {
        if self.is_immutable(now) {
            "i"
        } else {
            match self.access {
                Access::ReadWrite => "rw",
                Access::ReadOnly => "r",
            }
        }
    }
}

// ---------------------------------------------------------------- settings

/// Settings stored in the database: they travel with it and apply in every
/// mode; config.toml cannot switch them off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// removing an immutable attribute asks for the master password again
    #[serde(default = "yes")]
    pub immutable_needs_password: bool,
    /// `rm` moves to `/.trash` instead of deleting
    #[serde(default)]
    pub trash: bool,
    /// days before the trash is purged
    #[serde(default = "thirty")]
    pub trash_days: u32,
    /// nodes found unreachable: left out until they answer again
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub down: BTreeMap<String, NodeDown>,
    /// parallel connections per node learned by `node train`
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub streams: BTreeMap<String, Trained>,
    /// what an upload does with storages that do not tell their space
    #[serde(default)]
    pub unknown_space: UnknownSpace,
    /// uploads prefer the storages that are emptiest (in percent)
    #[serde(default = "yes")]
    pub balance: bool,
    /// privacy mode: decoy containers of random bytes, in percent of the
    /// containers there are (0: none)
    #[serde(default)]
    pub chaff: u8,
}

/// Storages that do not tell how much space they have left (older plugins,
/// servers without a quota) can run full while being written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnknownSpace {
    /// used only when the storages with known space are not enough
    #[default]
    Last,
    /// used like any other
    Normal,
    /// used only when named with `--nodes`
    Explicit,
}

impl UnknownSpace {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Last => "last",
            Self::Normal => "normal",
            Self::Explicit => "explicit",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "last" => Some(Self::Last),
            "normal" => Some(Self::Normal),
            "explicit" => Some(Self::Explicit),
            _ => None,
        }
    }
}

/// A node that did not answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDown {
    /// first found down
    pub since_unix: u64,
    /// last asked (it is asked again after a while)
    pub checked_unix: u64,
    pub error: String,
}

/// What `node train` found for a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trained {
    /// the most connections of either direction (older databases: the only value)
    pub streams: u32,
    /// bytes per second with the chosen connections, all together
    pub up_bps: u64,
    pub down_bps: u64,
    pub at_unix: u64,
    /// connections for uploads and for downloads (0: `streams`)
    #[serde(default, skip_serializing_if = "is_zero")]
    pub up_streams: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub down_streams: u32,
}

impl Trained {
    /// Connections for uploads.
    pub fn up(&self) -> u32 {
        if self.up_streams > 0 { self.up_streams } else { self.streams }
    }

    /// Connections for downloads.
    pub fn down(&self) -> u32 {
        if self.down_streams > 0 { self.down_streams } else { self.streams }
    }
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn yes() -> bool {
    true
}

fn thirty() -> u32 {
    30
}

impl Default for Settings {
    fn default() -> Self {
        Self { immutable_needs_password: true, trash: false, trash_days: 30, streams: BTreeMap::new(),
            unknown_space: UnknownSpace::default(),
            balance: true,
            chaff: 0, down: BTreeMap::new() }
    }
}

// ---------------------------------------------------------------- entries

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// `file_id` of the content
    pub content: Uuid,
    #[serde(default)]
    pub attr: Attr,
    pub created_unix: u64,
    pub modified_unix: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    /// passed on to new entries created in this directory
    #[serde(default)]
    pub attr: Attr,
    pub created_unix: u64,
}

/// An entry removed from the tree.
#[derive(Debug)]
pub struct Unlinked {
    /// its manifest, with the entry's path
    pub manifest: FileManifest,
    /// no entry refers to the content any more: its fragments can go
    pub orphaned: bool,
}

/// Result of merging another tree into this one.
#[derive(Debug, Default)]
pub struct Merged {
    pub added: Vec<String>,
    /// same path, different content: left as it is
    pub conflicts: Vec<String>,
}

/// One line of a directory listing.
#[derive(Debug, Clone, Serialize)]
pub struct DirItem {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub attr: Attr,
    /// bytes of the file (0 for a directory)
    pub size: u64,
    pub modified_unix: u64,
    /// entries sharing the file's content (1 = no copy; 0 for a directory)
    pub copies: u32,
}

/// What `rm` would remove.
#[derive(Debug, Default, Serialize)]
pub struct Preview {
    pub files: usize,
    pub dirs: usize,
    pub bytes: u64,
    pub read_only: Vec<String>,
    /// immutable files and directories: they stay
    pub immutable: Vec<String>,
}

/// What `rm` removed.
#[derive(Debug, Default)]
pub struct Removal {
    pub files: usize,
    pub dirs: usize,
    /// contents no entry uses any more: their fragments can go
    pub orphaned: Vec<FileManifest>,
    /// immutable files and directories that stayed (with the directories on their path)
    pub kept: Vec<String>,
}

/// A change of attributes (`attr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrChange {
    /// +r / -r
    ReadOnly(bool),
    /// +i, optionally until a time
    Immutable(Option<u64>),
    /// -i
    NotImmutable,
}

/// Sizes below a directory (`du`).
#[derive(Debug, Default, Serialize)]
pub struct Usage {
    pub files: usize,
    pub dirs: usize,
    /// all files added up
    pub bytes: u64,
    /// every content once (what is actually stored, before redundancy)
    pub stored_bytes: u64,
}

// ---------------------------------------------------------------- tree

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Tree {
    /// all directories except the root
    #[serde(default)]
    dirs: BTreeMap<String, DirEntry>,
    #[serde(default)]
    files: BTreeMap<String, FileEntry>,
    #[serde(default)]
    contents: BTreeMap<Uuid, FileManifest>,
    #[serde(default)]
    pub settings: Settings,
    /// the deletion queue: fragments of removed contents that are not deleted
    /// yet, per node and locator. A fragment leaves the queue only once its
    /// node confirmed the deletion, so a node that does not answer keeps its
    /// fragments queued instead of leaving them behind.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pending: BTreeMap<String, BTreeMap<String, Pending>>,
    /// what lies in the trash (`/.trash/<id>/<name>`), by id
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    trash: BTreeMap<String, Trashed>,
    /// decoy containers (privacy mode), per node: container -> hint
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    chaff: BTreeMap<String, BTreeMap<String, Option<String>>>,
    /// reserve containers (a decoy vault), per node: decoy containers that
    /// MistARCs never removes on its own; the real database records its own
    /// containers here in the decoy
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reserve: BTreeMap<String, BTreeMap<String, Option<String>>>,
    /// entries per content, rebuilt on load
    #[serde(skip)]
    refs: HashMap<Uuid, u32>,
}

/// The trash directory (setting `trash`).
pub const TRASH_DIR: &str = "/.trash";

/// A file or directory in the trash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trashed {
    /// where it was
    pub original: String,
    pub deleted_unix: u64,
}

/// A fragment waiting in the deletion queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// when it was queued
    pub since_unix: u64,
}

impl Tree {
    /// Where a trash entry keeps its item: `/.trash/<id>/<name>`.
    pub fn trashed_path(&self, id: &str) -> Option<String> {
        self.trash.get(id).map(|t| format!("{TRASH_DIR}/{id}/{}", name(&t.original)))
    }

    /// The trash, by id (oldest first: ids start with the deletion time).
    pub fn trash(&self) -> &BTreeMap<String, Trashed> {
        &self.trash
    }

    /// Moves a file or directory into the trash; returns its id. Immutable
    /// files refuse, as they do for every move.
    pub fn move_to_trash(&mut self, path: &str) -> Result<String> {
        let path = normalize_path(path);
        ensure!(!is_within(&path, TRASH_DIR), "{path} is in the trash already");
        let now = now_unix();
        let id = (1u32..)
            .map(|n| format!("{now}-{n}"))
            .find(|id| !self.trash.contains_key(id) && !self.dirs.contains_key(&format!("{TRASH_DIR}/{id}")))
            .expect("a free id");
        self.rename(&path, &format!("{TRASH_DIR}/{id}/{}", name(&path)))?;
        self.trash.insert(id.clone(), Trashed { original: path, deleted_unix: now });
        Ok(id)
    }

    /// Puts a trash entry back (to `to`, else where it was); returns the path.
    pub fn restore(&mut self, id: &str, to: Option<&str>) -> Result<String> {
        let t = self.trash.get(id).cloned().with_context(|| format!("{id} is not in the trash"))?;
        let from = format!("{TRASH_DIR}/{id}/{}", name(&t.original));
        ensure!(self.files.contains_key(&from) || self.dirs.contains_key(&from), "{id}: the item is no longer in {TRASH_DIR}");
        let to = to.map(normalize_path).unwrap_or(t.original);
        self.rename(&from, &to).with_context(|| format!("cannot restore to {to} (use --to)"))?;
        let _ = self.rmdir(&format!("{TRASH_DIR}/{id}"));
        self.trash.remove(id);
        Ok(to)
    }

    /// Trash entries deleted more than `days` days ago (`days` 0: none).
    pub fn expired_trash(&self, now: u64, days: u32) -> Vec<String> {
        if days == 0 {
            return Vec::new();
        }
        let limit = u64::from(days) * 86_400;
        self.trash.iter().filter(|(_, t)| now.saturating_sub(t.deleted_unix) >= limit).map(|(id, _)| id.clone()).collect()
    }

    /// Removes trash entries for good: their item and directory leave the
    /// tree; returns what became of the contents (orphaned ones to delete).
    pub fn empty_trash(&mut self, ids: &[String]) -> Result<Removal> {
        let mut out = Removal::default();
        for id in ids {
            let dir = format!("{TRASH_DIR}/{id}");
            if self.dirs.contains_key(&dir) {
                let r = self.remove(&dir, true)?;
                out.files += r.files;
                out.dirs += r.dirs.saturating_sub(1);
                out.orphaned.extend(r.orphaned);
                out.kept.extend(r.kept);
            }
            self.trash.remove(id);
        }
        Ok(out)
    }

    /// Forgets trash entries whose directory is gone (removed or moved by
    /// hand); returns how many.
    pub fn prune_trash(&mut self) -> usize {
        let before = self.trash.len();
        let dirs = &self.dirs;
        self.trash.retain(|id, _| dirs.contains_key(&format!("{TRASH_DIR}/{id}")));
        before - self.trash.len()
    }

    /// Queues the fragments of removed contents for deletion. A fragment in a
    /// container (privacy mode) is not deleted on its own: its container is
    /// queued once no content in the tree refers to it any more.
    pub fn queue_delete(&mut self, contents: &[FileManifest]) -> usize {
        let shards: Vec<crate::manifest::ShardInfo> =
            contents.iter().flat_map(|m| m.segments.iter().flat_map(|s| s.shards.iter().cloned())).collect();
        self.queue_shards(&shards)
    }

    /// Queues stored fragments the tree no longer refers to (after a move or
    /// a repair replaced them): a fragment of its own, or its container once
    /// no other fragment in the tree lies in it. Returns how many were queued.
    pub fn queue_shards(&mut self, shards: &[crate::manifest::ShardInfo]) -> usize {
        let now = now_unix();
        // objects still in use by what stays in the tree: containers, and
        // fragments a copy shares
        let used: std::collections::HashSet<(&str, &str)> = self
            .contents
            .values()
            .flat_map(|m| m.segments.iter().flat_map(|s| s.shards.iter()))
            .map(|sh| (sh.node.as_str(), crate::container::container_of(&sh.locator).unwrap_or(&sh.locator)))
            .collect();
        let mut queue: Vec<(String, String, Option<String>)> = Vec::new();
        for sh in shards {
            let object = crate::container::container_of(&sh.locator).unwrap_or(&sh.locator);
            if !used.contains(&(sh.node.as_str(), object)) {
                queue.push((sh.node.clone(), object.to_string(), sh.hint.clone()));
            }
        }
        let mut n = 0;
        for (node, locator, hint) in queue {
            if let std::collections::btree_map::Entry::Vacant(e) = self.pending.entry(node).or_default().entry(locator) {
                e.insert(Pending { hint, since_unix: now });
                n += 1;
            }
        }
        n
    }

    /// Points fragments on `node` to their new place after their container
    /// was rewritten: `moved` maps the old locator to the new one and its
    /// hint. Returns how many fragments were moved.
    pub fn relocate(&mut self, node: &str, moved: &HashMap<String, (String, Option<String>)>) -> usize {
        let mut n = 0;
        for m in self.contents.values_mut() {
            for sh in m.segments.iter_mut().flat_map(|s| s.shards.iter_mut()) {
                if sh.node == node
                    && let Some((locator, hint)) = moved.get(&sh.locator)
                {
                    sh.locator = locator.clone();
                    sh.hint = hint.clone();
                    n += 1;
                }
            }
        }
        n
    }

    /// Queues one object for deletion (a container nothing refers to any more).
    /// The decoy containers per node (container -> hint).
    pub fn chaff(&self) -> &BTreeMap<String, BTreeMap<String, Option<String>>> {
        &self.chaff
    }

    /// The reserve containers per node (container -> hint): decoy containers
    /// that are never trimmed, packed, checked or deleted on their own.
    pub fn reserve(&self) -> &BTreeMap<String, BTreeMap<String, Option<String>>> {
        &self.reserve
    }

    /// Replaces the reserve (the real database keeps a decoy's reserve equal
    /// to what it uses itself).
    pub fn set_reserve(&mut self, reserve: BTreeMap<String, BTreeMap<String, Option<String>>>) {
        self.reserve = reserve.into_iter().filter(|(_, c)| !c.is_empty()).collect();
    }

    /// Every object this catalog keeps on the storages, per node (container
    /// or plain locator -> hint): data, decoy and reserve containers, and
    /// what waits in the deletion queue.
    pub fn objects(&self) -> BTreeMap<String, BTreeMap<String, Option<String>>> {
        let mut all: BTreeMap<String, BTreeMap<String, Option<String>>> = BTreeMap::new();
        for content in self.contents.values() {
            for seg in &content.segments {
                for sh in &seg.shards {
                    let object = crate::container::container_of(&sh.locator).unwrap_or(&sh.locator);
                    all.entry(sh.node.clone()).or_default().entry(object.to_string()).or_insert_with(|| sh.hint.clone());
                }
            }
        }
        for map in [&self.chaff, &self.reserve] {
            for (node, objects) in map {
                all.entry(node.clone()).or_default().extend(objects.iter().map(|(o, h)| (o.clone(), h.clone())));
            }
        }
        for (node, queued) in &self.pending {
            all.entry(node.clone()).or_default().extend(queued.iter().map(|(o, p)| (o.clone(), p.hint.clone())));
        }
        all
    }

    /// Records a decoy container.
    pub fn add_chaff(&mut self, node: &str, container: &str, hint: Option<String>) {
        self.chaff.entry(node.to_string()).or_default().insert(container.to_string(), hint);
    }

    /// Takes a decoy container out and queues it for deletion.
    pub fn retire_chaff(&mut self, node: &str, container: &str) {
        let hint = self.chaff.get_mut(node).and_then(|c| c.remove(container));
        if let Some(hint) = hint {
            self.queue_object(node, container, hint);
        }
        self.chaff.retain(|_, c| !c.is_empty());
    }

    pub fn queue_object(&mut self, node: &str, locator: &str, hint: Option<String>) {
        self.pending.entry(node.to_string()).or_default().entry(locator.to_string()).or_insert(Pending { hint, since_unix: now_unix() });
    }

    /// The deletion queue, per node and locator.
    pub fn pending(&self) -> &BTreeMap<String, BTreeMap<String, Pending>> {
        &self.pending
    }

    pub fn pending_count(&self) -> usize {
        self.pending.values().map(BTreeMap::len).sum()
    }

    /// Takes fragments out of the queue once their node deleted them.
    pub fn strike_pending(&mut self, node: &str, locators: &[String]) {
        if let Some(q) = self.pending.get_mut(node) {
            for l in locators {
                q.remove(l);
            }
            if q.is_empty() {
                self.pending.remove(node);
            }
        }
    }

    /// Forgets the queue of a node (it is gone for good); returns how many.
    pub fn drop_pending(&mut self, node: &str) -> usize {
        self.pending.remove(node).map_or(0, |q| q.len())
    }

    /// Builds the tree from the flat list of the old catalog format (path ->
    /// manifest). Returns notes about paths that had to change.
    pub fn from_files(files: BTreeMap<String, FileManifest>) -> (Self, Vec<String>) {
        let mut tree = Tree::default();
        let mut notes = Vec::new();
        // a file that is also the parent of other files keeps its data under a new name
        let parents: std::collections::HashSet<String> =
            files.keys().filter_map(|p| parent(p).map(str::to_string)).flat_map(|p| ancestors_and_self(&p)).collect();
        for (path, mut m) in files {
            let path = normalize_path(&path);
            let mut target = path.clone();
            if parents.contains(&target) {
                let mut i = 1;
                target = format!("{path} (file)");
                while parents.contains(&target) || tree.files.contains_key(&target) {
                    i += 1;
                    target = format!("{path} (file {i})");
                }
                notes.push(format!("{path} was a file and a directory at once; the file is now {target}"));
            }
            m.path = target.clone();
            tree.ensure_dirs(&target, m.created_unix);
            tree.files.insert(
                target,
                FileEntry { content: m.file_id, attr: Attr::default(), created_unix: m.created_unix, modified_unix: m.created_unix },
            );
            tree.contents.insert(m.file_id, m);
        }
        (tree.reindexed(), notes)
    }

    /// Recomputes the reference counts (after loading).
    pub fn reindexed(mut self) -> Self {
        self.refs.clear();
        for e in self.files.values() {
            *self.refs.entry(e.content).or_default() += 1;
        }
        // contents nobody refers to would only leak fragments into the database
        let refs = &self.refs;
        self.contents.retain(|id, _| refs.contains_key(id));
        self
    }

    // -- reading -------------------------------------------------------------

    pub fn is_dir(&self, path: &str) -> bool {
        let path = normalize_path(path);
        path == "/" || self.dirs.contains_key(&path)
    }

    pub fn is_file(&self, path: &str) -> bool {
        self.files.contains_key(&normalize_path(path))
    }

    pub fn entry(&self, path: &str) -> Option<&FileEntry> {
        self.files.get(&normalize_path(path))
    }

    pub fn dir(&self, path: &str) -> Option<&DirEntry> {
        self.dirs.get(&normalize_path(path))
    }

    /// The manifest of the file at `path`, carrying that path.
    pub fn manifest(&self, path: &str) -> Option<FileManifest> {
        let path = normalize_path(path);
        let e = self.files.get(&path)?;
        let mut m = self.contents.get(&e.content)?.clone();
        m.path = path;
        Some(m)
    }

    /// How many entries share the content of the file at `path`.
    pub fn copies(&self, path: &str) -> u32 {
        self.entry(path).and_then(|e| self.refs.get(&e.content).copied()).unwrap_or(0)
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Every file at or below `dir`, each with its own path.
    pub fn files_under(&self, dir: &str) -> Vec<FileManifest> {
        let dir = normalize_path(dir);
        self.files.keys().filter(|p| is_within(p, &dir)).filter_map(|p| self.manifest(p)).collect()
    }

    /// One path per content at or below `dir` (the first in order): what
    /// health and repair check, so a copy is not checked twice.
    pub fn content_paths_under(&self, dir: &str) -> Vec<String> {
        let dir = normalize_path(dir);
        let mut seen = std::collections::HashSet::new();
        self.files.iter().filter(|(p, e)| is_within(p, &dir) && seen.insert(e.content)).map(|(p, _)| p.clone()).collect()
    }

    /// Every content once (for usage statistics).
    pub fn contents(&self) -> impl Iterator<Item = &FileManifest> {
        self.contents.values()
    }

    // -- writing -------------------------------------------------------------

    /// Checks that a file may be written at `path` before anything is uploaded.
    pub fn check_put(&self, path: &str, overwrite: bool) -> Result<()> {
        let path = normalize_path(path);
        ensure!(path != "/", "a file name is required");
        if self.dirs.contains_key(&path) {
            bail!("{path} is a directory");
        }
        let mut p = parent(&path);
        while let Some(d) = p {
            if self.files.contains_key(d) {
                bail!("{d} is a file, not a directory");
            }
            p = parent(d);
        }
        if let Some(e) = self.files.get(&path) {
            if !overwrite {
                bail!("{path} already exists (use --overwrite to replace it)");
            }
            if e.attr.is_immutable(now_unix()) {
                bail!("{path} is immutable (attribute i)");
            }
            if e.attr.access == Access::ReadOnly {
                bail!("{path} is read-only (attribute r)");
            }
        }
        Ok(())
    }

    /// Writes a file: a new entry (missing directories are created and the
    /// directory's attribute is passed on), or new content for an existing
    /// one (attribute and creation time stay). Returns the replaced content.
    pub fn put(&mut self, manifest: FileManifest) -> Result<Option<Unlinked>> {
        let path = normalize_path(&manifest.path);
        self.check_put(&path, true)?;
        let now = now_unix();
        let id = manifest.file_id;
        let old = match self.files.get_mut(&path) {
            Some(e) if e.content == id => None,
            Some(e) => {
                let old = e.content;
                e.content = id;
                e.modified_unix = now;
                Some(old)
            }
            None => {
                self.ensure_dirs(&path, now);
                let attr = parent(&path).and_then(|d| self.dirs.get(d)).map(|d| d.attr).unwrap_or_default();
                self.files.insert(path.clone(), FileEntry { content: id, attr, created_unix: now, modified_unix: now });
                None
            }
        };
        self.contents.entry(id).or_insert_with(|| FileManifest { path: path.clone(), ..manifest });
        self.recount(id);
        Ok(old.map(|o| self.release(o, &path)))
    }

    /// Replaces a content's fragments (repair, move): every entry sharing it
    /// sees the change.
    pub fn update_content(&mut self, manifest: FileManifest) -> Result<()> {
        let slot = self.contents.get_mut(&manifest.file_id).context("content not in the catalog")?;
        let path = std::mem::take(&mut slot.path);
        *slot = FileManifest { path, ..manifest };
        Ok(())
    }

    /// Removes the file at `path`. Read-only files may be removed (the shell
    /// asks first); immutable ones may not.
    pub fn unlink(&mut self, path: &str) -> Result<Unlinked> {
        let path = normalize_path(path);
        if self.dirs.contains_key(&path) || path == "/" {
            bail!("{path} is a directory");
        }
        let e = self.files.get(&path).with_context(|| format!("{path} not found"))?;
        if e.attr.is_immutable(now_unix()) {
            bail!("{path} is immutable (attribute i)");
        }
        let id = e.content;
        self.files.remove(&path);
        Ok(self.release(id, &path))
    }

    /// Renames or moves a file or a directory (only the catalog changes).
    /// Missing target directories are created.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let (from, to) = (normalize_path(from), normalize_path(to));
        ensure!(from != "/" && to != "/", "the root directory cannot be moved");
        if from == to {
            return Ok(());
        }
        if self.files.contains_key(&to) || self.dirs.contains_key(&to) {
            bail!("target {to} already exists");
        }
        let now = now_unix();
        if let Some(e) = self.files.get(&from) {
            if e.attr.is_immutable(now) {
                bail!("{from} is immutable (attribute i)");
            }
            self.check_parents_free(&to)?;
            let e = self.files.remove(&from).expect("present");
            self.ensure_dirs(&to, now);
            self.files.insert(to, e);
            return Ok(());
        }
        ensure!(self.dirs.contains_key(&from), "{from} not found");
        if let Some(p) = self.dirs.iter().find(|(p, d)| is_within(p, &from) && d.attr.is_immutable(now)).map(|(p, _)| p.clone()) {
            bail!("{p} is immutable (attribute i)");
        }
        ensure!(!is_within(&to, &from), "cannot move {from} into itself");
        if let Some(p) = self.files.iter().find(|(p, e)| is_within(p, &from) && e.attr.is_immutable(now)).map(|(p, _)| p.clone()) {
            bail!("{from} contains the immutable file {p}");
        }
        self.check_parents_free(&to)?;
        self.ensure_dirs(&to, now);
        let moved = |p: &str| format!("{to}{}", &p[from.len()..]);
        let dirs: Vec<String> = self.dirs.keys().filter(|p| is_within(p, &from)).cloned().collect();
        for d in dirs {
            let e = self.dirs.remove(&d).expect("listed");
            self.dirs.insert(moved(&d), e);
        }
        let files: Vec<String> = self.files.keys().filter(|p| is_within(p, &from)).cloned().collect();
        for f in files {
            let e = self.files.remove(&f).expect("listed");
            self.files.insert(moved(&f), e);
        }
        Ok(())
    }

    /// Creates a directory; with `parents` also missing parents (and no error
    /// if it exists).
    pub fn mkdir(&mut self, path: &str, parents: bool) -> Result<()> {
        let path = normalize_path(path);
        if path == "/" || self.dirs.contains_key(&path) {
            return if parents { Ok(()) } else { bail!("{path} already exists") };
        }
        ensure!(!self.files.contains_key(&path), "{path} is a file");
        self.check_parents_free(&path)?;
        if !parents {
            let p = parent(&path).unwrap_or("/");
            ensure!(self.is_dir(p), "{p} does not exist (use -p to create it)");
        }
        let now = now_unix();
        self.ensure_dirs(&path, now);
        let attr = parent(&path).and_then(|d| self.dirs.get(d)).map(|d| d.attr).unwrap_or_default();
        self.dirs.insert(path, DirEntry { attr, created_unix: now });
        Ok(())
    }

    /// Removes an empty directory.
    pub fn rmdir(&mut self, path: &str) -> Result<()> {
        let path = normalize_path(path);
        ensure!(path != "/", "the root directory cannot be removed");
        let d = self.dirs.get(&path).with_context(|| format!("{path} is not a directory"))?;
        ensure!(!d.attr.is_immutable(now_unix()), "{path} is immutable (attribute i)");
        let below = |p: &String| p != &path && is_within(p, &path);
        ensure!(!self.dirs.keys().any(below) && !self.files.keys().any(below), "{path} is not empty");
        self.dirs.remove(&path);
        Ok(())
    }

    /// Adds the entries of `other` that are missing here (with their
    /// attributes and contents) and its missing directories; a path with a
    /// different content is reported as a conflict and left alone.
    pub fn merge_from(&mut self, other: &Tree) -> Merged {
        let mut out = Merged::default();
        for (path, d) in &other.dirs {
            if !self.dirs.contains_key(path) && self.check_parents_free(path).is_ok() && !self.files.contains_key(path) {
                self.ensure_dirs(path, d.created_unix);
                self.dirs.insert(path.clone(), d.clone());
            }
        }
        for (path, e) in &other.files {
            match self.files.get(path) {
                Some(local) if local.content != e.content => out.conflicts.push(path.clone()),
                Some(_) => {}
                None if self.dirs.contains_key(path) || self.check_parents_free(path).is_err() => out.conflicts.push(path.clone()),
                None => {
                    let Some(m) = other.contents.get(&e.content) else { continue };
                    self.contents.entry(e.content).or_insert_with(|| m.clone());
                    self.ensure_dirs(path, e.created_unix);
                    self.files.insert(path.clone(), e.clone());
                    *self.refs.entry(e.content).or_default() += 1;
                    out.added.push(path.clone());
                }
            }
        }
        // the other side's deletion queue, but never a fragment this side
        // still uses (a file the other side removed may live on here)
        let used: std::collections::HashSet<(&str, &str)> = self
            .contents
            .values()
            .flat_map(|m| m.segments.iter().flat_map(|s| s.shards.iter()))
            .map(|sh| (sh.node.as_str(), sh.locator.as_str()))
            .collect();
        let mut queued = Vec::new();
        for (node, q) in &other.pending {
            for (locator, p) in q {
                if !used.contains(&(node.as_str(), locator.as_str())) {
                    queued.push((node.clone(), locator.clone(), p.clone()));
                }
            }
        }
        for (node, locator, p) in queued {
            self.pending.entry(node).or_default().entry(locator).or_insert(p);
        }
        out
    }

    // -- internals -----------------------------------------------------------

    fn ensure_dirs(&mut self, path: &str, now: u64) {
        let mut missing = Vec::new();
        let mut p = parent(path);
        while let Some(d) = p {
            if d == "/" || self.dirs.contains_key(d) {
                break;
            }
            missing.push(d.to_string());
            p = parent(d);
        }
        for d in missing.into_iter().rev() {
            let attr = parent(&d).and_then(|x| self.dirs.get(x)).map(|x| x.attr).unwrap_or_default();
            self.dirs.insert(d, DirEntry { attr, created_unix: now });
        }
    }

    /// No file may sit where a directory of `path` would have to be.
    fn check_parents_free(&self, path: &str) -> Result<()> {
        let mut p = parent(path);
        while let Some(d) = p {
            if self.files.contains_key(d) {
                bail!("{d} is a file, not a directory");
            }
            p = parent(d);
        }
        Ok(())
    }

    /// Sets the reference count of a content from the entries.
    fn recount(&mut self, id: Uuid) {
        let n = self.files.values().filter(|e| e.content == id).count() as u32;
        if n == 0 {
            self.refs.remove(&id);
        } else {
            self.refs.insert(id, n);
        }
    }

    /// One entry less for `id`; drops the content when none is left.
    fn release(&mut self, id: Uuid, path: &str) -> Unlinked {
        let left = self.refs.get(&id).copied().unwrap_or(1).saturating_sub(1);
        let mut manifest = if left == 0 {
            self.refs.remove(&id);
            self.contents.remove(&id)
        } else {
            self.refs.insert(id, left);
            self.contents.get(&id).cloned()
        }
        .expect("content of an entry is in the catalog");
        manifest.path = path.to_string();
        Unlinked { manifest, orphaned: left == 0 }
    }
}

// ---------------------------------------------------------------- navigation

impl Tree {
    /// Names directly inside `dir`: (name, path, is_dir).
    fn children(&self, dir: &str) -> Vec<(String, String, bool)> {
        let prefix = if dir == "/" { "/".to_string() } else { format!("{dir}/") };
        let direct = |p: &String| p.starts_with(&prefix) && p.len() > prefix.len() && !p[prefix.len()..].contains('/');
        let mut out: Vec<(String, String, bool)> = self
            .dirs
            .range(prefix.clone()..)
            .map(|(p, _)| p)
            .take_while(|p| p.starts_with(&prefix))
            .filter(|p| direct(p))
            .map(|p| (name(p).to_string(), p.clone(), true))
            .collect();
        out.extend(
            self.files
                .range(prefix.clone()..)
                .map(|(p, _)| p)
                .take_while(|p| p.starts_with(&prefix))
                .filter(|p| direct(p))
                .map(|p| (name(p).to_string(), p.clone(), false)),
        );
        out
    }

    /// Expands a path argument against `cwd`: wildcards in its last part
    /// match the names in that directory (sorted); without wildcards the
    /// resolved path itself, existing or not.
    pub fn expand(&self, cwd: &str, input: &str) -> Result<Vec<String>> {
        let path = resolve(cwd, input);
        let dir = parent(&path).unwrap_or("/");
        ensure!(!has_wildcards(dir), "wildcards only in the last part of a path: {input}");
        let pattern = name(&path);
        if !has_wildcards(pattern) {
            return Ok(vec![path]);
        }
        ensure!(self.is_dir(dir), "{dir} is not a directory");
        let mut out: Vec<String> = self.children(dir).into_iter().filter(|(n, _, _)| glob_match(pattern, n)).map(|(_, p, _)| p).collect();
        ensure!(!out.is_empty(), "no match for {input}");
        out.sort();
        Ok(out)
    }

    /// The listing line of one path.
    pub fn item(&self, path: &str) -> Option<DirItem> {
        let path = normalize_path(path);
        if path == "/" {
            return Some(DirItem { name: "/".into(), path, is_dir: true, attr: Attr::default(), size: 0, modified_unix: 0, copies: 0 });
        }
        if let Some(d) = self.dirs.get(&path) {
            return Some(DirItem { name: name(&path).into(), path: path.clone(), is_dir: true, attr: d.attr, size: 0, modified_unix: d.created_unix, copies: 0 });
        }
        let e = self.files.get(&path)?;
        Some(DirItem {
            name: name(&path).into(),
            path: path.clone(),
            is_dir: false,
            attr: e.attr,
            size: self.contents.get(&e.content).map(|m| m.size).unwrap_or(0),
            modified_unix: e.modified_unix,
            copies: self.refs.get(&e.content).copied().unwrap_or(1),
        })
    }

    /// Everything directly inside a directory, sorted by name.
    pub fn read_dir(&self, dir: &str) -> Result<Vec<DirItem>> {
        let dir = normalize_path(dir);
        ensure!(self.is_dir(&dir), "{dir} is not a directory");
        let mut out: Vec<DirItem> = self.children(&dir).into_iter().filter_map(|(_, p, _)| self.item(&p)).collect();
        out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.name.cmp(&b.name)));
        Ok(out)
    }

    /// Where `cp`/`mv` put `from` when the target is `to`: into `to` if that
    /// is a directory, otherwise `to` itself.
    pub fn target_for(&self, from: &str, to: &str) -> String {
        let to = normalize_path(to);
        if self.is_dir(&to) { join(&to, name(&normalize_path(from))) } else { to }
    }

    /// Copies a file (a new entry sharing its content: nothing is uploaded)
    /// or, with `recursive`, a directory. Copies get the attribute of the
    /// directory they land in. Returns the number of files copied.
    pub fn copy(&mut self, from: &str, to: &str, recursive: bool) -> Result<usize> {
        let (from, to) = (normalize_path(from), normalize_path(to));
        ensure!(to != "/", "a target name is required");
        if self.files.contains_key(&to) || self.dirs.contains_key(&to) {
            bail!("target {to} already exists");
        }
        self.check_parents_free(&to)?;
        let now = now_unix();
        if let Some(e) = self.files.get(&from) {
            let content = e.content;
            self.ensure_dirs(&to, now);
            let attr = parent(&to).and_then(|d| self.dirs.get(d)).map(|d| d.attr).unwrap_or_default();
            self.files.insert(to, FileEntry { content, attr, created_unix: now, modified_unix: now });
            *self.refs.entry(content).or_default() += 1;
            return Ok(1);
        }
        ensure!(self.is_dir(&from), "{from} not found");
        ensure!(recursive, "{from} is a directory (use -r)");
        ensure!(!is_within(&to, &from), "cannot copy {from} into itself");
        let mapped = |p: &str| if from == "/" { format!("{to}{p}") } else { format!("{to}{}", &p[from.len()..]) };
        self.mkdir(&to, true)?;
        let dirs: Vec<String> = self.dirs.keys().filter(|p| is_within(p, &from) && **p != from).cloned().collect();
        for d in dirs {
            self.mkdir(&mapped(&d), true)?;
        }
        let files: Vec<(String, Uuid)> = self.files.iter().filter(|(p, _)| is_within(p, &from)).map(|(p, e)| (p.clone(), e.content)).collect();
        for (f, content) in &files {
            let target = mapped(f);
            let attr = parent(&target).and_then(|d| self.dirs.get(d)).map(|d| d.attr).unwrap_or_default();
            self.files.insert(target, FileEntry { content: *content, attr, created_unix: now, modified_unix: now });
            *self.refs.entry(*content).or_default() += 1;
        }
        Ok(files.len())
    }

    /// What removing `path` (a file, or a directory with everything in it)
    /// would touch.
    pub fn preview(&self, path: &str) -> Result<Preview> {
        let path = normalize_path(path);
        let now = now_unix();
        let mut out = Preview::default();
        let add_file = |out: &mut Preview, p: &str, e: &FileEntry| {
            if e.attr.is_immutable(now) {
                out.immutable.push(p.to_string());
                return;
            }
            out.files += 1;
            out.bytes += self.contents.get(&e.content).map(|m| m.size).unwrap_or(0);
            if e.attr.access == Access::ReadOnly {
                out.read_only.push(p.to_string());
            }
        };
        if let Some(e) = self.files.get(&path) {
            add_file(&mut out, &path, e);
            return Ok(out);
        }
        ensure!(self.is_dir(&path), "{path} not found");
        for (p, e) in self.files.iter().filter(|(p, _)| is_within(p, &path)) {
            add_file(&mut out, p, e);
        }
        for (p, d) in self.dirs.iter().filter(|(p, _)| is_within(p, &path)) {
            if d.attr.is_immutable(now) {
                out.immutable.push(format!("{p}/"));
            } else {
                out.dirs += 1;
            }
        }
        Ok(out)
    }

    /// Removes a file, or with `recursive` a directory and everything in it.
    /// Immutable files and directories stay, and so do the directories on
    /// their path; the root directory itself always stays.
    pub fn remove(&mut self, path: &str, recursive: bool) -> Result<Removal> {
        let path = normalize_path(path);
        let mut out = Removal::default();
        if self.files.contains_key(&path) {
            let u = self.unlink(&path)?;
            out.files = 1;
            if u.orphaned {
                out.orphaned.push(u.manifest);
            }
            return Ok(out);
        }
        ensure!(self.is_dir(&path), "{path} not found");
        ensure!(recursive, "{path} is a directory (use -r, or rd for an empty one)");
        let now = now_unix();
        let files: Vec<String> = self.files.keys().filter(|p| is_within(p, &path)).cloned().collect();
        for f in files {
            if self.files[&f].attr.is_immutable(now) {
                out.kept.push(f);
                continue;
            }
            let u = self.unlink(&f)?;
            out.files += 1;
            if u.orphaned {
                out.orphaned.push(u.manifest);
            }
        }
        // deepest first, so a directory is empty when its turn comes
        let mut dirs: Vec<String> = self.dirs.keys().filter(|p| is_within(p, &path)).cloned().collect();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.matches('/').count()));
        for d in dirs {
            if self.dirs[&d].attr.is_immutable(now) {
                out.kept.push(format!("{d}/"));
            } else if self.rmdir(&d).is_ok() {
                out.dirs += 1;
            }
        }
        Ok(out)
    }

    /// Changes the attribute of a file or directory; with `recursive` also of
    /// everything below a directory. Returns how many entries changed.
    pub fn set_attr(&mut self, path: &str, change: AttrChange, recursive: bool) -> Result<usize> {
        let path = normalize_path(path);
        let apply = |a: &mut Attr| {
            let before = *a;
            match change {
                AttrChange::ReadOnly(true) => a.access = Access::ReadOnly,
                AttrChange::ReadOnly(false) => a.access = Access::ReadWrite,
                AttrChange::Immutable(until_unix) => a.immutable = Some(Immutable { until_unix }),
                AttrChange::NotImmutable => a.immutable = None,
            }
            usize::from(*a != before)
        };
        if let Some(e) = self.files.get_mut(&path) {
            return Ok(apply(&mut e.attr));
        }
        ensure!(self.is_dir(&path), "{path} not found");
        ensure!(path != "/" || recursive, "the root directory has no attribute of its own (use -R for everything in it)");
        let mut n = 0;
        for (p, d) in self.dirs.iter_mut() {
            if *p == path || (recursive && is_within(p, &path)) {
                n += apply(&mut d.attr);
            }
        }
        if recursive {
            for (_, e) in self.files.iter_mut().filter(|(p, _)| is_within(p, &path)) {
                n += apply(&mut e.attr);
            }
        }
        Ok(n)
    }

    /// Files, directories and bytes at or below `path`.
    pub fn usage(&self, path: &str) -> Result<Usage> {
        let path = normalize_path(path);
        let mut out = Usage::default();
        let mut seen = std::collections::HashSet::new();
        let size = |id: &Uuid| self.contents.get(id).map(|m| m.size).unwrap_or(0);
        if let Some(e) = self.files.get(&path) {
            let s = size(&e.content);
            return Ok(Usage { files: 1, dirs: 0, bytes: s, stored_bytes: s });
        }
        ensure!(self.is_dir(&path), "{path} not found");
        for e in self.files.iter().filter(|(p, _)| is_within(p, &path)).map(|(_, e)| e) {
            out.files += 1;
            out.bytes += size(&e.content);
            if seen.insert(e.content) {
                out.stored_bytes += size(&e.content);
            }
        }
        out.dirs = self.dirs.keys().filter(|p| is_within(p, &path) && **p != path).count();
        Ok(out)
    }

    /// Paths below `dir` whose name matches the pattern (directories end in `/`).
    pub fn find(&self, dir: &str, pattern: &str) -> Result<Vec<String>> {
        let dir = normalize_path(dir);
        ensure!(self.is_dir(&dir), "{dir} is not a directory");
        let mut out: Vec<String> = self
            .dirs
            .keys()
            .filter(|p| is_within(p, &dir) && **p != dir && glob_match(pattern, name(p)))
            .map(|p| format!("{p}/"))
            .chain(self.files.keys().filter(|p| is_within(p, &dir) && glob_match(pattern, name(p))).cloned())
            .collect();
        out.sort();
        Ok(out)
    }
}

/// `p` and all its parents except the root.
fn ancestors_and_self(p: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Some(p);
    while let Some(c) = cur {
        if c == "/" {
            break;
        }
        out.push(c.to_string());
        cur = parent(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(path: &str) -> FileManifest {
        FileManifest {
            file_id: Uuid::new_v4(),
            path: path.into(),
            size: 1,
            hash: String::new(),
            k: 1,
            n: 1,
            segment_size: 1,
            dek: String::new(),
            created_unix: 100,
            segments: Vec::new(),
        }
    }

    #[test]
    fn paths() {
        assert_eq!(normalize_path("a/b"), "/a/b");
        assert_eq!(normalize_path("\\a\\b\\"), "/a/b");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path("//x/./y"), "/x/y");
        assert_eq!(parent("/a/b"), Some("/a"));
        assert_eq!(parent("/a"), Some("/"));
        assert_eq!(parent("/"), None);
        assert_eq!(name("/a/b.txt"), "b.txt");
        assert!(is_within("/a/b", "/a") && is_within("/a", "/a") && is_within("/a", "/"));
        assert!(!is_within("/ab", "/a"));
    }

    #[test]
    fn converts_the_flat_catalog() {
        let files: BTreeMap<String, FileManifest> =
            ["/test/a.bin", "/test/sub/b.bin", "/c.bin"].iter().map(|p| (p.to_string(), manifest(p))).collect();
        let (t, notes) = Tree::from_files(files);
        assert!(notes.is_empty());
        assert!(t.is_dir("/") && t.is_dir("/test") && t.is_dir("/test/sub"));
        assert!(t.is_file("/test/a.bin") && t.is_file("/c.bin"));
        assert_eq!(t.files_under("/test").len(), 2);
        assert_eq!(t.entry("/c.bin").unwrap().created_unix, 100);
        // a path that was a file and a directory at once
        let files: BTreeMap<String, FileManifest> = ["/a", "/a/b"].iter().map(|p| (p.to_string(), manifest(p))).collect();
        let (t, notes) = Tree::from_files(files);
        assert_eq!(notes.len(), 1);
        assert!(t.is_dir("/a") && t.is_file("/a/b") && t.is_file("/a (file)"));
        assert_eq!(t.manifest("/a (file)").unwrap().path, "/a (file)");
    }

    #[test]
    fn shared_content_goes_with_the_last_entry() {
        let mut t = Tree::default();
        let m = manifest("/x/a");
        t.put(m.clone()).unwrap();
        t.put(FileManifest { path: "/y/b".into(), ..m.clone() }).unwrap();
        assert_eq!(t.copies("/x/a"), 2);
        assert_eq!(t.content_paths_under("/").len(), 1, "one content, checked once");
        assert_eq!(t.contents().count(), 1);
        let u = t.unlink("/x/a").unwrap();
        assert!(!u.orphaned && u.manifest.path == "/x/a");
        assert_eq!(t.copies("/y/b"), 1);
        let u = t.unlink("/y/b").unwrap();
        assert!(u.orphaned);
        assert_eq!(t.contents().count(), 0);
    }

    #[test]
    fn overwrite_replaces_content_of_one_entry_only() {
        let mut t = Tree::default();
        let m = manifest("/a");
        t.put(m.clone()).unwrap();
        t.put(FileManifest { path: "/b".into(), ..m.clone() }).unwrap();
        let replaced = t.put(manifest("/a")).unwrap().expect("old content");
        assert!(!replaced.orphaned, "/b still uses it");
        assert_ne!(t.entry("/a").unwrap().content, t.entry("/b").unwrap().content);
        assert_eq!(t.contents().count(), 2);
        let replaced = t.put(manifest("/b")).unwrap().expect("old content");
        assert!(replaced.orphaned);
        assert_eq!(t.contents().count(), 2);
    }

    #[test]
    fn attributes_guard_entries() {
        let mut t = Tree::default();
        t.put(manifest("/r")).unwrap();
        t.put(manifest("/i")).unwrap();
        t.files.get_mut("/r").unwrap().attr.access = Access::ReadOnly;
        t.files.get_mut("/i").unwrap().attr.immutable = Some(Immutable { until_unix: None });
        assert!(t.check_put("/r", true).is_err());
        assert!(t.check_put("/i", true).is_err());
        assert!(t.check_put("/r", false).is_err(), "exists");
        assert!(t.rename("/i", "/j").is_err());
        assert!(t.unlink("/i").is_err());
        t.rename("/r", "/r2").unwrap();
        t.unlink("/r2").unwrap();
        // an expired immutable date no longer protects
        t.files.get_mut("/i").unwrap().attr.immutable = Some(Immutable { until_unix: Some(1) });
        assert_eq!(t.entry("/i").unwrap().attr.label(now_unix()), "rw");
        t.unlink("/i").unwrap();
    }

    #[test]
    fn directories() {
        let mut t = Tree::default();
        assert!(t.mkdir("/a/b", false).is_err(), "parent missing");
        t.mkdir("/a/b", true).unwrap();
        assert!(t.mkdir("/a", false).is_err(), "exists");
        t.put(manifest("/a/b/f")).unwrap();
        assert!(t.check_put("/a/b/f/g", false).is_err(), "a file is no directory");
        assert!(t.check_put("/a/b", false).is_err(), "a directory is no file");
        assert!(t.rmdir("/a/b").is_err(), "not empty");
        t.rename("/a", "/z/a").unwrap();
        assert!(t.is_file("/z/a/b/f") && t.is_dir("/z/a/b") && !t.is_dir("/a"));
        assert!(t.rename("/z", "/z/a/q").is_err(), "into itself");
        t.unlink("/z/a/b/f").unwrap();
        t.rmdir("/z/a/b").unwrap();
        // a directory passes its attribute on
        t.dirs.get_mut("/z/a").unwrap().attr.access = Access::ReadOnly;
        t.put(manifest("/z/a/new")).unwrap();
        assert_eq!(t.entry("/z/a/new").unwrap().attr.access, Access::ReadOnly);
        // a directory holding an immutable file cannot move
        t.files.get_mut("/z/a/new").unwrap().attr.immutable = Some(Immutable { until_unix: None });
        assert!(t.rename("/z", "/w").is_err());
    }

    #[test]
    fn merging() {
        let mut a = Tree::default();
        let shared = manifest("/s");
        a.put(shared.clone()).unwrap();
        a.put(manifest("/clash")).unwrap();
        let mut b = Tree::default();
        b.put(shared).unwrap();
        b.put(manifest("/clash")).unwrap();
        b.put(manifest("/new/x")).unwrap();
        b.mkdir("/empty", false).unwrap();
        let r = a.merge_from(&b);
        assert_eq!(r.added, vec!["/new/x".to_string()]);
        assert_eq!(r.conflicts, vec!["/clash".to_string()]);
        assert!(a.is_dir("/empty") && a.is_file("/new/x"));
        assert_eq!(a.copies("/new/x"), 1);
    }

    #[test]
    fn serialized_tree_keeps_its_counts() {
        let mut t = Tree::default();
        let m = manifest("/a");
        t.put(m.clone()).unwrap();
        t.put(FileManifest { path: "/b".into(), ..m }).unwrap();
        let back: Tree = serde_json::from_str::<Tree>(&serde_json::to_string(&t).unwrap()).unwrap().reindexed();
        assert_eq!(back.copies("/a"), 2);
        assert!(back.settings.immutable_needs_password && !back.settings.trash);
        assert!(!serde_json::to_string(&t).unwrap().contains("pending"), "an empty queue is not written");
    }

    #[test]
    fn a_container_is_deleted_only_when_no_file_uses_it() {
        let in_container = |path: &str, offset: u32| FileManifest {
            segments: vec![crate::manifest::SegmentInfo {
                index: 0,
                len: 1,
                shard_len: 1,
                shards: vec![crate::manifest::ShardInfo { index: 0, node: "n".into(), locator: format!("box@{offset}+100"), hash: String::new(), hint: Some("id-box".into()) }],
            }],
            ..manifest(path)
        };
        let mut t = Tree::default();
        t.put(in_container("/a", 0)).unwrap();
        t.put(in_container("/b", 100)).unwrap();
        let a = t.remove("/a", false).unwrap();
        assert_eq!(t.queue_delete(&a.orphaned), 0, "/b still lives in the container");
        let b = t.remove("/b", false).unwrap();
        assert_eq!(t.queue_delete(&b.orphaned), 1);
        assert_eq!(t.pending()["n"]["box"].hint.as_deref(), Some("id-box"), "the container itself, with its hint");
    }

    #[test]
    fn the_trash_keeps_restores_and_empties() {
        let mut t = Tree::default();
        t.put(manifest("/docs/a.txt")).unwrap();
        t.put(manifest("/docs/sub/b.txt")).unwrap();
        t.put(manifest("/c.txt")).unwrap();

        // a file and a directory go into the trash; nothing is orphaned yet
        let a = t.move_to_trash("/c.txt").unwrap();
        let d = t.move_to_trash("/docs").unwrap();
        assert!(!t.is_file("/c.txt") && !t.is_dir("/docs"));
        assert_eq!(t.trashed_path(&a).unwrap(), format!("{TRASH_DIR}/{a}/c.txt"));
        assert!(t.is_file(&format!("{TRASH_DIR}/{d}/docs/sub/b.txt")));
        assert_eq!(t.trash().len(), 2);
        assert!(t.move_to_trash(&format!("{TRASH_DIR}/{a}/c.txt")).is_err(), "not twice");

        // back where it was; an occupied place needs --to
        assert_eq!(t.restore(&a, None).unwrap(), "/c.txt");
        assert!(t.is_file("/c.txt") && !t.is_dir(&format!("{TRASH_DIR}/{a}")));
        t.mkdir("/docs", false).unwrap();
        assert!(t.restore(&d, None).is_err(), "/docs exists again");
        assert_eq!(t.restore(&d, Some("/old-docs")).unwrap(), "/old-docs");
        assert!(t.is_file("/old-docs/sub/b.txt"));
        assert!(t.trash().is_empty());

        // expiry and emptying: the contents are free only now
        let e = t.move_to_trash("/old-docs").unwrap();
        let deleted = t.trash()[&e].deleted_unix;
        assert!(t.expired_trash(deleted + 86_399, 1).is_empty());
        assert_eq!(t.expired_trash(deleted + 86_400, 1), vec![e.clone()]);
        assert!(t.expired_trash(deleted + 10_000_000, 0).is_empty(), "0 days: only by hand");
        let r = t.empty_trash(&[e]).unwrap();
        assert_eq!((r.files, r.orphaned.len()), (2, 2));
        assert!(t.trash().is_empty());

        // removed by hand inside the trash: the entry is forgotten
        let f = t.move_to_trash("/c.txt").unwrap();
        t.remove(&format!("{TRASH_DIR}/{f}"), true).unwrap();
        assert_eq!(t.prune_trash(), 1);
        let back: Tree = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert!(back.trash().is_empty());
    }

    #[test]
    fn the_deletion_queue_is_kept_and_merged_safely() {
        // a content with two fragments on node "n", locators <path>-0 and <path>-1
        let with_shards = |path: &str| FileManifest {
            segments: vec![crate::manifest::SegmentInfo {
                index: 0,
                len: 1,
                shard_len: 1,
                shards: (0..2)
                    .map(|i| crate::manifest::ShardInfo { index: i, node: "n".into(), locator: format!("{path}-{i}"), hash: String::new(), hint: None })
                    .collect(),
            }],
            ..manifest(path)
        };
        let mut t = Tree::default();
        let m = with_shards("/a");
        t.put(m.clone()).unwrap();
        let removed = t.remove("/a", false).unwrap();
        assert_eq!(t.queue_delete(&removed.orphaned), m.fragment_count());
        assert_eq!(t.queue_delete(&removed.orphaned), 0, "queued once");
        let back: Tree = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(back.pending(), t.pending());
        // an older database without a queue still reads
        let old: Tree = serde_json::from_str(r#"{"dirs":{},"files":{},"contents":{}}"#).unwrap();
        assert_eq!(old.pending_count(), 0);

        // merging: the other side's queue comes along, except fragments this
        // side still uses (here: the other side removed a file that lives on)
        let mut here = Tree::default();
        here.put(m.clone()).unwrap();
        let mut there = Tree::default();
        let gone = with_shards("/gone");
        there.queue_delete(&[m.clone(), gone.clone()]);
        here.merge_from(&there);
        assert_eq!(here.pending_count(), gone.fragment_count(), "only the fragments nobody here uses");
        let (node, locator) = (&gone.segments[0].shards[0].node, &gone.segments[0].shards[0].locator);
        assert!(here.pending()[node].contains_key(locator));
    }

    #[test]
    fn resolving_and_patterns() {
        assert_eq!(resolve("/a/b", "c"), "/a/b/c");
        assert_eq!(resolve("/a/b", ".."), "/a");
        assert_eq!(resolve("/a/b", "../.."), "/");
        assert_eq!(resolve("/a/b", "../../../.."), "/");
        assert_eq!(resolve("/a/b", "."), "/a/b");
        assert_eq!(resolve("/a/b", "/x/./y/../z"), "/x/z");
        assert_eq!(resolve("/", "x\\y"), "/x/y");
        assert_eq!(join("/", "a"), "/a");
        assert!(glob_match("*.log", "a.log") && glob_match("a?c", "abc") && glob_match("*", "") && glob_match("a*b*c", "aXXbYc"));
        assert!(!glob_match("*.log", "a.txt") && !glob_match("a?c", "ac") && !glob_match("a*b", "ac"));
    }

    #[test]
    fn listing_and_wildcards() {
        let mut t = Tree::default();
        t.put(manifest("/d/b.log")).unwrap();
        t.put(manifest("/d/a.log")).unwrap();
        t.put(manifest("/d/c.txt")).unwrap();
        t.mkdir("/d/sub", false).unwrap();
        t.put(manifest("/d/sub/deep.log")).unwrap();
        let names: Vec<String> = t.read_dir("/d").unwrap().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["a.log", "b.log", "c.txt", "sub"]);
        assert_eq!(t.read_dir("/").unwrap().len(), 1);
        assert_eq!(t.expand("/d", "*.log").unwrap(), ["/d/a.log", "/d/b.log"]);
        assert_eq!(t.expand("/", "d/sub/../c.txt").unwrap(), ["/d/c.txt"]);
        assert!(t.expand("/d", "*.pdf").is_err());
        assert!(t.expand("/", "*/a.log").is_err());
        assert_eq!(t.find("/", "*.log").unwrap(), ["/d/a.log", "/d/b.log", "/d/sub/deep.log"]);
        assert_eq!(t.target_for("/d/a.log", "/d/sub"), "/d/sub/a.log");
        assert_eq!(t.target_for("/d/a.log", "/d/z.log"), "/d/z.log");
    }

    #[test]
    fn copies_share_content() {
        let mut t = Tree::default();
        t.put(manifest("/src/a")).unwrap();
        t.put(manifest("/src/x/b")).unwrap();
        assert_eq!(t.copy("/src/a", "/dst/a2", false).unwrap(), 1);
        assert_eq!(t.copies("/src/a"), 2);
        assert!(t.copy("/src", "/dst2", false).is_err(), "directory needs -r");
        assert_eq!(t.copy("/src", "/dst2", true).unwrap(), 2);
        assert!(t.is_file("/dst2/x/b") && t.is_dir("/dst2/x"));
        assert_eq!(t.copies("/src/a"), 3);
        assert_eq!(t.contents().count(), 2, "nothing new stored");
        assert!(t.copy("/src", "/src/inner", true).is_err(), "into itself");
        let u = t.usage("/").unwrap();
        assert_eq!((u.files, u.bytes, u.stored_bytes), (5, 5, 2));
    }

    #[test]
    fn recursive_remove_keeps_immutable() {
        let mut t = Tree::default();
        t.put(manifest("/a/keep/i")).unwrap();
        t.put(manifest("/a/keep/x")).unwrap();
        t.put(manifest("/a/r")).unwrap();
        t.put(manifest("/b/y")).unwrap();
        t.set_attr("/a/keep/i", AttrChange::Immutable(None), false).unwrap();
        t.set_attr("/a/r", AttrChange::ReadOnly(true), false).unwrap();
        let p = t.preview("/").unwrap();
        assert_eq!((p.files, p.read_only.len(), p.immutable.len()), (3, 1, 1));
        assert!(t.remove("/a", false).is_err(), "directory needs -r");
        let r = t.remove("/", true).unwrap();
        assert_eq!((r.files, r.orphaned.len()), (3, 3));
        assert_eq!(r.kept, ["/a/keep/i"]);
        assert!(t.is_file("/a/keep/i") && t.is_dir("/a/keep") && !t.is_dir("/b"));
        assert_eq!(t.file_count(), 1);
        // an immutable directory stays too
        t.mkdir("/locked", false).unwrap();
        t.set_attr("/locked", AttrChange::Immutable(None), false).unwrap();
        assert!(t.rmdir("/locked").is_err() && t.rename("/locked", "/l2").is_err());
        let r = t.remove("/", true).unwrap();
        assert!(r.kept.contains(&"/locked/".to_string()));
        t.set_attr("/locked", AttrChange::NotImmutable, false).unwrap();
        t.rmdir("/locked").unwrap();
    }

    #[test]
    fn attributes_recursively() {
        let mut t = Tree::default();
        t.put(manifest("/d/a")).unwrap();
        t.put(manifest("/d/e/b")).unwrap();
        assert!(t.set_attr("/", AttrChange::ReadOnly(true), false).is_err());
        assert_eq!(t.set_attr("/d", AttrChange::ReadOnly(true), false).unwrap(), 1, "only the directory");
        assert_eq!(t.entry("/d/a").unwrap().attr.access, Access::ReadWrite);
        assert_eq!(t.set_attr("/d", AttrChange::ReadOnly(true), true).unwrap(), 3, "/d/e, /d/a, /d/e/b");
        assert_eq!(t.set_attr("/d/a", AttrChange::Immutable(Some(now_unix() + 3600)), false).unwrap(), 1);
        assert_eq!(t.item("/d/a").unwrap().attr.label(now_unix()), "i");
        assert_eq!(t.set_attr("/d/a", AttrChange::NotImmutable, false).unwrap(), 1);
        assert_eq!(t.item("/d/a").unwrap().attr.label(now_unix()), "r");
    }
}
