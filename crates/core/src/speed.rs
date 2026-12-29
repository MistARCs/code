//! Speed chart: measured throughput, latency and reliability per node.
//!
//! Every transfer updates an exponentially weighted moving average, so recent
//! measurements count more than old ones. The chart is persisted between runs
//! and used to rank nodes before the first fragment of a download arrives.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Weight of a new sample in the moving average.
const ALPHA: f64 = 0.3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeSpeed {
    /// Download throughput in bytes per second.
    pub down_bps: Option<f64>,
    /// Upload throughput in bytes per second.
    pub up_bps: Option<f64>,
    pub successes: u64,
    pub failures: u64,
    pub updated_unix: u64,
}

impl NodeSpeed {
    fn ewma(old: Option<f64>, sample: f64) -> Option<f64> {
        Some(match old {
            Some(o) => o * (1.0 - ALPHA) + sample * ALPHA,
            None => sample,
        })
    }

    fn touch(&mut self) {
        self.updated_unix = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    }

    pub fn record_down(&mut self, bytes: usize, elapsed: Duration) {
        let secs = elapsed.as_secs_f64().max(0.001);
        self.down_bps = Self::ewma(self.down_bps, bytes as f64 / secs);
        self.successes += 1;
        self.touch();
    }

    pub fn record_up(&mut self, bytes: usize, elapsed: Duration) {
        let secs = elapsed.as_secs_f64().max(0.001);
        self.up_bps = Self::ewma(self.up_bps, bytes as f64 / secs);
        self.successes += 1;
        self.touch();
    }

    pub fn record_failure(&mut self) {
        self.failures += 1;
        self.touch();
    }

    /// Share of failed operations (0.0 - 1.0).
    pub fn failure_rate(&self) -> f64 {
        let total = self.successes + self.failures;
        if total == 0 { 0.0 } else { self.failures as f64 / total as f64 }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpeedChart {
    pub nodes: BTreeMap<String, NodeSpeed>,
}

impl SpeedChart {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        Ok(serde_json::from_slice(&raw).unwrap_or_default())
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
