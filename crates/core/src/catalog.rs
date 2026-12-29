//! Local catalog: the virtual file system (see [`crate::vfs`]) stored as one
//! encrypted JSON blob (catalog key derived from the master key).
//!
//! Format version 2 holds the tree (directories, entries, contents,
//! settings). Version 1 (a flat list path -> manifest) is converted when it
//! is opened and written as version 2 on the next save; older programs then
//! refuse the catalog instead of seeing it empty.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::crypto::{SecretKey, open_blob, seal_blob};
use crate::manifest::FileManifest;
pub use crate::vfs::normalize_path;
use crate::vfs::{Tree, Unlinked};

const CATALOG_AAD: &[u8] = b"MistARCs catalog v1";
const VERSION: u32 = 2;

#[derive(Debug, Default, Serialize, Deserialize)]
struct CatalogData {
    version: u32,
    /// generation of the remote database this catalog is based on
    #[serde(default)]
    db_generation: Option<u64>,
    /// version 1 only
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    files: BTreeMap<String, FileManifest>,
    #[serde(default)]
    tree: Tree,
}

pub struct Catalog {
    /// None: in-memory catalog (remote database mode), never written locally
    path: Option<PathBuf>,
    key: SecretKey,
    db_generation: Option<u64>,
    tree: Tree,
    /// what the conversion from an older format had to change
    notes: Vec<String>,
    /// opened in an older format (not yet written in the current one)
    converted: bool,
}

impl Catalog {
    pub fn open(path: impl AsRef<Path>, key: SecretKey) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let data: CatalogData = if path.exists() {
            let raw = std::fs::read(&path).with_context(|| format!("cannot read catalog {}", path.display()))?;
            let plain = zeroize::Zeroizing::new(open_blob(&key, CATALOG_AAD, &raw).context("catalog cannot be decrypted")?);
            serde_json::from_slice(&plain).context("catalog is corrupt")?
        } else {
            CatalogData { version: VERSION, ..Default::default() }
        };
        anyhow::ensure!(data.version <= VERSION, "the catalog was written by a newer MistARCs (format {}); update the program", data.version);
        let converted = data.version < VERSION;
        let (tree, notes) = if converted { Tree::from_files(data.files) } else { (data.tree.reindexed(), Vec::new()) };
        Ok(Self { path: Some(path), key, db_generation: data.db_generation, tree, notes, converted })
    }

    /// Catalog that only lives in memory (loaded from the remote database).
    pub fn memory(key: SecretKey, tree: Tree) -> Self {
        Self { path: None, key, db_generation: None, tree, notes: Vec::new(), converted: false }
    }

    /// Opened in an older format; saving writes the current one.
    pub fn converted(&self) -> bool {
        self.converted
    }

    /// Notes from converting an older format (shown once, then empty).
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    /// The file system, e.g. to write it into the remote database.
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    pub fn tree_mut(&mut self) -> &mut Tree {
        &mut self.tree
    }

    /// Replaces the whole file system (restoring from the remote database).
    pub fn replace_tree(&mut self, tree: Tree) {
        self.tree = tree;
    }

    /// Remote database generation this catalog was last synchronised with.
    pub fn db_generation(&self) -> Option<u64> {
        self.db_generation
    }

    pub fn set_db_generation(&mut self, generation: u64) {
        self.db_generation = Some(generation);
    }

    pub fn is_memory(&self) -> bool {
        self.path.is_none()
    }

    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let data = CatalogData { version: VERSION, db_generation: self.db_generation, files: BTreeMap::new(), tree: self.tree.clone() };
        let tmp = path.with_extension("tmp");
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(&data)?);
        std::fs::write(&tmp, seal_blob(&self.key, CATALOG_AAD, &plain)?)?;
        std::fs::rename(&tmp, path).context("cannot replace catalog file")?;
        Ok(())
    }

    // -- the file system (see vfs::Tree) ---------------------------------------

    /// The manifest of the file at `path`, carrying that path.
    pub fn get(&self, path: &str) -> Option<FileManifest> {
        self.tree.manifest(path)
    }

    pub fn contains(&self, path: &str) -> bool {
        self.tree.is_file(path)
    }

    /// See [`Tree::check_put`].
    pub fn check_put(&self, path: &str, overwrite: bool) -> Result<()> {
        self.tree.check_put(path, overwrite)
    }

    /// Writes a file at `manifest.path`; returns the content it replaced.
    pub fn put(&mut self, manifest: FileManifest) -> Result<Option<Unlinked>> {
        self.tree.put(manifest)
    }

    /// New fragments for a content (repair, move), seen by all its entries.
    pub fn update_content(&mut self, manifest: FileManifest) -> Result<()> {
        self.tree.update_content(manifest)
    }

    pub fn unlink(&mut self, path: &str) -> Result<Unlinked> {
        self.tree.unlink(path)
    }

    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.tree.rename(from, to)
    }

    /// Files at or below the given directory, each with its own path.
    pub fn list(&self, prefix: &str) -> Vec<FileManifest> {
        self.tree.files_under(prefix)
    }

    /// Every file, each with its own path.
    pub fn all(&self) -> Vec<FileManifest> {
        self.tree.files_under("/")
    }

    /// One path per content at or below `prefix` (for health and repair).
    pub fn content_paths(&self, prefix: &str) -> Vec<String> {
        self.tree.content_paths_under(prefix)
    }
}
