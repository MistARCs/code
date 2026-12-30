//! Transformers between the engine and a node's connector (experimental).
//!
//! With the node option `transform = "video"`, every fragment is stored as a
//! video with sound (`mistarcs-transform`): `<key>.avi`, colourful noise whose
//! picture and sound carry the encrypted fragment. Made for storage that keeps
//! files unchanged (cloud drives, messengers as documents, object storage).
//!
//! Reading is automatic on every node: a fragment that comes back as one of
//! these videos is decoded, anything else is passed on unchanged. A node can
//! therefore switch the option on or off at any time: fragments stored before
//! stay readable, under either name (`<key>` or `<key>.avi`).

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use bytes::Bytes;
use mistarcs_core::{Backend, Capabilities, Stored, Target};
use mistarcs_transform::video;

const EXT: &str = ".avi";

/// How a node transforms its fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transform {
    None,
    Video,
}

impl Transform {
    /// The value of the node option `transform` (missing = none).
    pub fn parse(value: Option<&str>) -> Result<Self> {
        match value.map(str::trim) {
            None | Some("") | Some("none") => Ok(Self::None),
            Some("video") => Ok(Self::Video),
            Some(other) => bail!("unknown transform '{other}' (known: video, none)"),
        }
    }
}

/// A node's connector with its transform.
pub struct Transformed {
    inner: Arc<dyn Backend>,
    transform: Transform,
    options: video::VideoOptions,
}

impl Transformed {
    pub fn new(inner: Arc<dyn Backend>, transform: Transform) -> Result<Self> {
        let me = Self { inner, transform, options: video::VideoOptions::default() };
        if transform == Transform::Video && me.max_input().is_some_and(|m| m == 0) {
            bail!("this node's objects are too small to hold a video frame (transform = \"video\")");
        }
        Ok(me)
    }

    /// The largest fragment whose video stays within the connector's limit:
    /// whole frames, each about 1.6 x its data, counted with a margin.
    fn max_input(&self) -> Option<u64> {
        let max = self.inner.capabilities().max_object_size?;
        let cap = video::frame_capacity(&self.options).ok()? as u64;
        let per_frame = cap * 17 / 10 + 4096;
        Some(max.saturating_sub(64 * 1024) / per_frame * cap)
    }

    /// A plain name (a key) rather than a connector's own id (e.g. Telegram's).
    fn is_name(locator: &str) -> bool {
        !locator.contains(':') && !locator.ends_with(EXT)
    }

    /// The names to try for a locator, the likelier one first.
    fn names(&self, locator: &str) -> Vec<String> {
        if !Self::is_name(locator) {
            return vec![locator.to_string()];
        }
        let avi = format!("{locator}{EXT}");
        match self.transform {
            Transform::Video => vec![avi, locator.to_string()],
            Transform::None => vec![locator.to_string(), avi],
        }
    }
}

/// Decodes a fragment that came back as one of our videos; anything else is
/// returned as it is.
fn unwrap(data: Bytes) -> Result<Bytes> {
    if data.len() < 12 || &data[..4] != b"RIFF" || &data[8..12] != b"AVI " {
        return Ok(data);
    }
    match video::decode(&data) {
        Ok((out, _)) => Ok(Bytes::from(out)),
        // an AVI, but not one of ours: a fragment is never one, so pass it on
        Err(e) if e.0.contains("not made by this transformer") => Ok(data),
        Err(e) => Err(anyhow::anyhow!("{e}")).context("stored video is damaged"),
    }
}

#[async_trait]
impl Backend for Transformed {
    fn kind(&self) -> &'static str {
        self.inner.kind()
    }

    fn capabilities(&self) -> Capabilities {
        let mut c = self.inner.capabilities();
        if self.transform == Transform::Video {
            c.max_object_size = self.max_input();
        }
        c
    }

    async fn put(&self, key: &str, data: Bytes) -> Result<String> {
        if self.transform == Transform::None {
            return self.inner.put(key, data).await;
        }
        let o = self.options.clone();
        let avi = tokio::task::spawn_blocking(move || video::encode(&data, &o)).await?.map_err(|e| anyhow::anyhow!("{e}"))?;
        let name = format!("{key}{EXT}");
        let locator = self.inner.put(&name, Bytes::from(avi)).await?;
        // name-based connectors: keep the plain key as the locator
        Ok(if locator == name { key.to_string() } else { locator })
    }

    async fn get(&self, locator: &str) -> Result<Bytes> {
        let mut first_err = None;
        for name in self.names(locator) {
            match self.inner.get(&name).await {
                Ok(data) => return tokio::task::spawn_blocking(move || unwrap(data)).await?,
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        Err(first_err.unwrap_or_else(|| anyhow::anyhow!("not found")))
    }

    async fn exists(&self, locator: &str) -> Result<bool> {
        for name in self.names(locator) {
            if self.inner.exists(&name).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn delete(&self, locator: &str) -> Result<()> {
        for name in self.names(locator) {
            self.inner.delete(&name).await?;
        }
        Ok(())
    }

    async fn put_hinted(&self, key: &str, data: Bytes) -> Result<Stored> {
        if self.transform == Transform::None {
            return self.inner.put_hinted(key, data).await;
        }
        let o = self.options.clone();
        let avi = tokio::task::spawn_blocking(move || video::encode(&data, &o)).await?.map_err(|e| anyhow::anyhow!("{e}"))?;
        let name = format!("{key}{EXT}");
        let stored = self.inner.put_hinted(&name, Bytes::from(avi)).await?;
        // name-based connectors: keep the plain key as the locator
        let locator = if stored.locator == name { key.to_string() } else { stored.locator };
        Ok(Stored { locator, hint: stored.hint })
    }

    /// With a hint the backend finds the one stored object (video or not)
    /// without trying both names; without one, or if that fails, as `get`.
    async fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
        if let Some(h) = hint
            && let Some(name) = self.names(locator).into_iter().next()
            && let Ok(data) = self.inner.get_hinted(&name, Some(h)).await
        {
            return tokio::task::spawn_blocking(move || unwrap(data)).await?;
        }
        self.get(locator).await
    }

    async fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        if let Some(h) = hint
            && let Some(name) = self.names(locator).into_iter().next()
            && self.inner.exists_hinted(&name, Some(h)).await?
        {
            return Ok(true);
        }
        self.exists(locator).await
    }

    async fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        match (hint, self.names(locator).into_iter().next()) {
            // the hint names the stored object: one request instead of one per name
            (Some(h), Some(name)) => self.inner.delete_hinted(&name, Some(h)).await,
            _ => self.delete(locator).await,
        }
    }

    async fn delete_many(&self, targets: &[Target]) -> Vec<(String, String)> {
        // a target with a hint: its stored object; without: every name it may
        // have; a failed name fails its locator
        let mut owner = HashMap::new();
        let mut inner = Vec::new();
        for t in targets {
            let names = self.names(&t.locator);
            let names: Vec<String> = if t.hint.is_some() { names.into_iter().take(1).collect() } else { names };
            for n in names {
                owner.insert(n.clone(), t.locator.clone());
                inner.push(Target::new(n, t.hint.clone()));
            }
        }
        let mut failed: Vec<(String, String)> = Vec::new();
        for (name, why) in self.inner.delete_many(&inner).await {
            let l = owner.get(&name).cloned().unwrap_or(name);
            if !failed.iter().any(|(f, _)| *f == l) {
                failed.push((l, why));
            }
        }
        failed
    }

    async fn quota(&self) -> Result<Option<mistarcs_core::Quota>> {
        self.inner.quota().await
    }

    async fn overhead(&self) -> mistarcs_core::Overhead {
        self.inner.overhead().await
    }

    async fn list(&self) -> Result<Vec<String>> {
        let mut names: Vec<String> = self.inner.list().await?.into_iter().map(|n| n.strip_suffix(EXT).map(str::to_string).unwrap_or(n)).collect();
        names.sort();
        names.dedup();
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    /// An in-memory connector.
    #[derive(Default)]
    struct Mem(Mutex<BTreeMap<String, Bytes>>, Option<u64>);

    #[async_trait]
    impl Backend for Mem {
        fn kind(&self) -> &'static str {
            "mem"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities { max_object_size: self.1, ..Default::default() }
        }
        async fn put(&self, key: &str, data: Bytes) -> Result<String> {
            self.0.lock().unwrap().insert(key.to_string(), data);
            Ok(key.to_string())
        }
        async fn get(&self, l: &str) -> Result<Bytes> {
            self.0.lock().unwrap().get(l).cloned().context("not found")
        }
        async fn exists(&self, l: &str) -> Result<bool> {
            Ok(self.0.lock().unwrap().contains_key(l))
        }
        async fn delete(&self, l: &str) -> Result<()> {
            self.0.lock().unwrap().remove(l);
            Ok(())
        }
        async fn list(&self) -> Result<Vec<String>> {
            Ok(self.0.lock().unwrap().keys().cloned().collect())
        }
    }

    #[tokio::test]
    async fn video_on_and_off_and_back() {
        let mem: Arc<Mem> = Arc::new(Mem::default());
        let frag = Bytes::from((0..500_000u32).map(|i| (i * 7 % 256) as u8).collect::<Vec<u8>>());

        // stored plain before the transform was switched on
        let off = Transformed::new(mem.clone(), Transform::None).unwrap();
        assert_eq!(off.put("old", frag.clone()).await.unwrap(), "old");

        let on = Transformed::new(mem.clone(), Transform::Video).unwrap();
        assert_eq!(on.put("new", frag.clone()).await.unwrap(), "new");
        let stored = mem.0.lock().unwrap().get("new.avi").cloned().unwrap();
        assert_eq!(&stored[..4], b"RIFF", "stored as a video");
        assert_eq!(on.get("new").await.unwrap(), frag);
        assert_eq!(on.get("old").await.unwrap(), frag, "older plain fragments stay readable");
        assert_eq!(on.list().await.unwrap(), vec!["new".to_string(), "old".to_string()]);
        assert!(on.exists("new").await.unwrap() && on.exists("old").await.unwrap());

        // switched off again: the videos still decode
        assert_eq!(off.get("new").await.unwrap(), frag);
        off.delete("new").await.unwrap();
        assert!(!on.exists("new").await.unwrap());
        assert!(Transform::parse(Some("film")).is_err());
    }

    #[tokio::test]
    async fn size_limit_is_translated() {
        let small: Arc<Mem> = Arc::new(Mem(Mutex::default(), Some(1 << 20)));
        assert!(Transformed::new(small, Transform::Video).is_err(), "1 MiB cannot hold a frame");
        let tg: Arc<Mem> = Arc::new(Mem(Mutex::default(), Some(20_000_000)));
        let t = Transformed::new(tg, Transform::Video).unwrap();
        let max = t.capabilities().max_object_size.unwrap();
        assert!(max >= 4 << 20, "{max}");
        // the largest fragment really fits
        let mut rng = mistarcs_transform::Rng::new(3);
        let data = Bytes::from((0..max).map(|_| rng.next_u64() as u8).collect::<Vec<u8>>());
        let avi = video::encode(&data, &video::VideoOptions::default()).unwrap();
        assert!(avi.len() as u64 <= 20_000_000, "{}", avi.len());
    }
}
