//! Per-file metadata: where every shard of every segment lives.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileManifest {
    pub file_id: Uuid,
    pub path: String,
    pub size: u64,
    /// BLAKE3 of the complete original file, hex encoded.
    pub hash: String,
    pub k: u16,
    pub n: u16,
    pub segment_size: u32,
    /// Random data key of this file version, hex encoded. The catalog itself
    /// is encrypted; the key is also stored in every fragment header.
    pub dek: String,
    pub created_unix: u64,
    pub segments: Vec<SegmentInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentInfo {
    pub index: u32,
    /// Original (unpadded) length of this segment.
    pub len: u32,
    pub shard_len: u32,
    pub shards: Vec<ShardInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardInfo {
    pub index: u16,
    /// Node name from the configuration.
    pub node: String,
    /// Backend specific locator returned by `Backend::put`.
    pub locator: String,
    /// BLAKE3 of the complete fragment object (header + payload), hex encoded.
    pub hash: String,
    /// What the backend gave back besides the locator to find the object
    /// without a lookup (e.g. a cloud file id); absent for most backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl FileManifest {
    /// All distinct node names used by this file.
    pub fn nodes(&self) -> Vec<String> {
        let mut v: Vec<String> =
            self.segments.iter().flat_map(|s| s.shards.iter().map(|sh| sh.node.clone())).collect();
        v.sort();
        v.dedup();
        v
    }

    pub fn fragment_count(&self) -> usize {
        self.segments.iter().map(|s| s.shards.len()).sum()
    }
}
