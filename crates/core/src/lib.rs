//! MistARCs core: erasure coded distribution of files across many storage nodes.
//!
//! Pipeline (write): file -> segments -> k data shards + (n-k) recovery shards
//! -> one self-describing fragment per shard -> one node per shard.
//! Any k of the n fragments of a segment restore it.

pub mod backend;
pub mod bundle;
pub mod catalog;
pub mod codec;
pub mod container;
pub mod crypto;
pub mod download;
pub mod engine;
pub mod format;
pub mod manifest;
pub mod placement;
pub mod plain;
pub mod remote_db;
pub mod speed;
pub mod train;
pub mod vfs;

pub use backend::{Backend, Capabilities, Overhead, Quota, Stored, Target};
pub use bundle::{BundleKey, ManifestBundle, NodeRef};
pub use catalog::Catalog;
pub use crypto::{Keys, VaultFile};
pub use engine::{ContainerStats, DefragNode, DeleteReport, Engine, PurgeJob, PurgeOutcome, PurgeReport, EngineOptions, FileHealth, HealthStatus, NodeStates, NodeTransfer, OpReport, Progress, TransferKind, TransferState, UploadReport};
pub use download::DownloadReport;
pub use manifest::FileManifest;
pub use speed::SpeedChart;
pub use vfs::{Pending, Tree};
