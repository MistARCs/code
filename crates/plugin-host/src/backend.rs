//! A plugin node presented to the core as an ordinary [`Backend`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use bytes::Bytes;
use mistarcs_core::{Backend, Capabilities};
use mistarcs_plugin_sdk::abi::{self, CapsV1, Node, Sink, Slice};

use crate::host_api::HostTable;
use crate::native::NativePlugin;

/// An opened plugin node. Closed when the last user is gone — including plugin
/// calls still running on a worker thread after the caller gave up (the
/// download scheduler cancels hedged requests), so the node is never closed
/// under a running call.
struct Inner {
    plugin: Arc<NativePlugin>,
    node: Node,
    _host: HostTable,
}

// SAFETY: plugin nodes are `Send + Sync` by the plugin contract.
unsafe impl Send for Inner {}
unsafe impl Sync for Inner {}

impl Drop for Inner {
    fn drop(&mut self) {
        // SAFETY: `node` came from this plugin's `open` and is closed once
        unsafe { (self.plugin.vt().close)(self.node) };
    }
}

/// An opened node of a security provider: named operations only.
pub(crate) struct NativeFactor {
    inner: Inner,
}

impl NativeFactor {
    pub fn open(plugin: Arc<NativePlugin>, host: HostTable, options_json: String) -> Result<Self> {
        let host_ptr = host.as_ptr() as usize;
        let p = plugin.clone();
        let (code, node, err) = std::thread::scope(|s| {
            s.spawn(move || {
                let mut node: Node = std::ptr::null_mut();
                let mut err = Vec::new();
                // SAFETY: the host table stays alive in `Inner` until the node is closed
                let code = unsafe { (p.vt().open)(host_ptr as *const abi::HostV1, Slice::of(options_json.as_bytes()), &mut node, Sink::bytes(&mut err)) };
                (code, node as usize, err)
            })
            .join()
            .unwrap_or((abi::ERROR, 0, b"plugin open panicked".to_vec()))
        });
        if code != abi::OK || node == 0 {
            bail!("{}: {}", plugin.kind, String::from_utf8_lossy(&err));
        }
        if !plugin.has_call() {
            bail!("{}: the plugin is too old for this program (no operations)", plugin.kind);
        }
        Ok(Self { inner: Inner { plugin, node: node as Node, _host: host } })
    }

    /// Runs a named operation (on its own thread: host functions may block).
    pub fn call(&self, op: &str, input: &[u8]) -> Result<Vec<u8>> {
        let inner = &self.inner;
        let (code, out, err) = std::thread::scope(|s| {
            s.spawn(|| {
                let (mut out, mut err) = (Vec::new(), Vec::new());
                // SAFETY: `node` is open while `inner` lives
                let code = unsafe { (inner.plugin.vt().call)(inner.node, Slice::of(op.as_bytes()), Slice::of(input), Sink::bytes(&mut out), Sink::bytes(&mut err)) };
                (code, out, err)
            })
            .join()
            .unwrap_or((abi::ERROR, Vec::new(), b"plugin call panicked".to_vec()))
        });
        match code {
            abi::OK => Ok(out),
            _ => Err(anyhow!("{}", String::from_utf8_lossy(&err))),
        }
    }
}

pub(crate) struct PluginBackend {
    inner: Arc<Inner>,
    caps: Capabilities,
    /// the plugin deletes several objects with one `delete_many` (until it says it cannot)
    batch: AtomicBool,
}

impl PluginBackend {
    /// Opens a node. Runs on its own thread: the plugin may already use host
    /// functions, which block on the runtime.
    pub fn open(plugin: Arc<NativePlugin>, host: HostTable, options_json: String) -> Result<Self> {
        let host_ptr = host.as_ptr() as usize;
        let p = plugin.clone();
        let (code, node, err) = std::thread::scope(|s| {
            s.spawn(move || {
                let mut node: Node = std::ptr::null_mut();
                let mut err = Vec::new();
                // SAFETY: host table stays alive in `Inner` until the node is closed
                let code = unsafe {
                    (p.vt().open)(
                        host_ptr as *const abi::HostV1,
                        Slice::of(options_json.as_bytes()),
                        &mut node,
                        Sink::bytes(&mut err),
                    )
                };
                (code, node as usize, err)
            })
            .join()
            .unwrap_or((abi::ERROR, 0, b"plugin open panicked".to_vec()))
        });
        if code != abi::OK || node == 0 {
            bail!("{}: cannot open node: {}", plugin.kind, String::from_utf8_lossy(&err));
        }
        let node = node as Node;
        let mut c = CapsV1::default();
        unsafe { (plugin.vt().capabilities)(node, &mut c) };
        let caps = Capabilities {
            max_object_size: (c.max_object_size > 0).then_some(c.max_object_size),
            can_list: c.can_list != 0,
            max_concurrency: c.streams.max(1) as usize,
            batch_delete: plugin.manifest.batch_delete,
        };
        Ok(Self { inner: Arc::new(Inner { plugin, node, _host: host }), caps, batch: AtomicBool::new(true) })
    }

    /// Runs a plugin call on a worker thread.
    /// The plugin declares hints (see `Manifest::hints`).
    fn hints(&self) -> bool {
        self.inner.plugin.manifest.hints && self.inner.plugin.has_call()
    }

    /// Runs one of the SDK's named operations; returns the code and the
    /// output (or the error text).
    async fn op(&self, name: &'static str, input: Vec<u8>) -> Result<(i32, Vec<u8>)> {
        self.call(move |i| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            // SAFETY: `node` is open while `inner` lives
            let code = unsafe { (i.plugin.vt().call)(i.node, Slice::of(name.as_bytes()), Slice::of(&input), Sink::bytes(&mut out), Sink::bytes(&mut err)) };
            Ok((code, if code == abi::OK { out } else { err }))
        })
        .await
    }

    async fn call<T: Send + 'static>(&self, f: impl FnOnce(&Inner) -> Result<T> + Send + 'static) -> Result<T> {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || f(&inner)).await.map_err(|e| anyhow!("plugin call failed: {e}"))?
    }
}

/// `locator[<TAB>hint]`, as plugins with hints read it.
fn target_text(locator: &str, hint: Option<&str>) -> String {
    match hint {
        Some(h) => format!("{locator}\t{h}"),
        None => locator.to_string(),
    }
}

/// `locator[<TAB>hint]` from a plugin's `put_hinted`.
fn stored_from(out: &[u8]) -> Result<mistarcs_core::Stored> {
    let text = String::from_utf8(out.to_vec()).map_err(|_| anyhow!("plugin returned an invalid locator"))?;
    Ok(match text.split_once('\t') {
        Some((l, h)) => mistarcs_core::Stored { locator: l.to_string(), hint: Some(h.to_string()).filter(|h| !h.is_empty()) },
        None => mistarcs_core::Stored { locator: text, hint: None },
    })
}

fn check(kind: &str, code: i32, err: &[u8]) -> Result<()> {
    match code {
        abi::OK => Ok(()),
        abi::NOT_FOUND => bail!("{kind}: not found: {}", String::from_utf8_lossy(err)),
        abi::FULL => Err(mistarcs_core::backend::StorageFull(format!("{kind}: {}", String::from_utf8_lossy(err))).into()),
        _ => bail!("{kind}: {}", String::from_utf8_lossy(err)),
    }
}

fn utf8(kind: &str, b: Vec<u8>) -> Result<String> {
    String::from_utf8(b).map_err(|_| anyhow!("{kind}: plugin returned an invalid locator"))
}

#[async_trait]
impl Backend for PluginBackend {
    fn kind(&self) -> &'static str {
        self.inner.plugin.kind
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    async fn put(&self, key: &str, data: Bytes) -> Result<String> {
        let key = key.to_string();
        self.call(move |i| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = unsafe {
                (i.plugin.vt().put)(i.node, Slice::of(key.as_bytes()), Slice::of(&data), Sink::bytes(&mut out), Sink::bytes(&mut err))
            };
            check(i.plugin.kind, code, &err)?;
            utf8(i.plugin.kind, out)
        })
        .await
    }

    async fn get(&self, locator: &str) -> Result<Bytes> {
        let locator = locator.to_string();
        self.call(move |i| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code =
                unsafe { (i.plugin.vt().get)(i.node, Slice::of(locator.as_bytes()), Sink::bytes(&mut out), Sink::bytes(&mut err)) };
            check(i.plugin.kind, code, &err)?;
            Ok(Bytes::from(out))
        })
        .await
    }

    async fn exists(&self, locator: &str) -> Result<bool> {
        let locator = locator.to_string();
        self.call(move |i| {
            let mut found = 0u8;
            let mut err = Vec::new();
            let code = unsafe { (i.plugin.vt().exists)(i.node, Slice::of(locator.as_bytes()), &mut found, Sink::bytes(&mut err)) };
            if code == abi::NOT_FOUND {
                return Ok(false);
            }
            check(i.plugin.kind, code, &err)?;
            Ok(found != 0)
        })
        .await
    }

    async fn put_hinted(&self, key: &str, data: Bytes) -> Result<mistarcs_core::Stored> {
        if !self.hints() {
            return Ok(mistarcs_core::Stored { locator: self.put(key, data).await?, hint: None });
        }
        let mut input = key.as_bytes().to_vec();
        input.push(0);
        input.extend_from_slice(&data);
        let (code, out) = self.op(mistarcs_plugin_sdk::PUT_HINTED, input).await?;
        check(self.inner.plugin.kind, code, &out)?;
        stored_from(&out)
    }

    async fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
        if !self.hints() {
            return self.get(locator).await;
        }
        let (code, out) = self.op(mistarcs_plugin_sdk::GET_HINTED, target_text(locator, hint).into_bytes()).await?;
        check(self.inner.plugin.kind, code, &out)?;
        Ok(Bytes::from(out))
    }

    async fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        if !self.hints() {
            return self.exists(locator).await;
        }
        let (code, out) = self.op(mistarcs_plugin_sdk::EXISTS_HINTED, target_text(locator, hint).into_bytes()).await?;
        check(self.inner.plugin.kind, code, &out)?;
        Ok(out == b"1")
    }

    async fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        if !self.hints() {
            return self.delete(locator).await;
        }
        let (code, out) = self.op(mistarcs_plugin_sdk::DELETE_HINTED, target_text(locator, hint).into_bytes()).await?;
        if code == abi::NOT_FOUND {
            return Ok(());
        }
        check(self.inner.plugin.kind, code, &out)
    }

    async fn overhead(&self) -> mistarcs_core::Overhead {
        if !self.inner.plugin.has_call() {
            return mistarcs_core::Overhead::default();
        }
        let r = self
            .call(move |i| {
                let (mut out, mut err) = (Vec::new(), Vec::new());
                let op = mistarcs_plugin_sdk::OVERHEAD;
                // SAFETY: `node` is open while `inner` lives
                let code = unsafe { (i.plugin.vt().call)(i.node, Slice::of(op.as_bytes()), Slice::of(b""), Sink::bytes(&mut out), Sink::bytes(&mut err)) };
                if code == abi::OK { Ok(out) } else { Err(anyhow!("{}", String::from_utf8_lossy(&err))) }
            })
            .await;
        // nothing, an error or an older plugin: the object takes its own size
        r.ok().filter(|o| !o.is_empty()).and_then(|o| serde_json::from_slice(&o).ok()).unwrap_or_default()
    }

    async fn quota(&self) -> Result<Option<mistarcs_core::Quota>> {
        if !self.inner.plugin.has_call() {
            return Ok(None);
        }
        let r = self
            .call(move |i| {
                let (mut out, mut err) = (Vec::new(), Vec::new());
                let op = mistarcs_plugin_sdk::QUOTA;
                // SAFETY: `node` is open while `inner` lives
                let code = unsafe { (i.plugin.vt().call)(i.node, Slice::of(op.as_bytes()), Slice::of(b""), Sink::bytes(&mut out), Sink::bytes(&mut err)) };
                if code == abi::OK { Ok(out) } else { Err(anyhow!("{}", String::from_utf8_lossy(&err))) }
            })
            .await;
        match r {
            Ok(out) if out.is_empty() => Ok(None),
            Ok(out) => Ok(Some(serde_json::from_slice(&out).map_err(|e| anyhow!("{}: invalid quota answer: {e}", self.inner.plugin.kind))?)),
            // an older plugin
            Err(e) if format!("{e:#}").contains("has no operation") => Ok(None),
            Err(e) => Err(e.context(format!("{}: quota", self.inner.plugin.kind))),
        }
    }

    async fn delete_many(&self, targets: &[mistarcs_core::Target]) -> Vec<(String, String)> {
        if self.inner.plugin.has_call() && self.batch.load(Ordering::Relaxed) {
            // hints only for plugins that understand them
            let hints = self.hints();
            let input = targets.iter().map(|t| if hints { target_text(&t.locator, t.hint.as_deref()) } else { t.locator.clone() }).collect::<Vec<_>>().join("\n");
            let r = self
                .call(move |i| {
                    let (mut out, mut err) = (Vec::new(), Vec::new());
                    let op = mistarcs_plugin_sdk::DELETE_MANY;
                    // SAFETY: `node` is open while `inner` lives
                    let code = unsafe { (i.plugin.vt().call)(i.node, Slice::of(op.as_bytes()), Slice::of(input.as_bytes()), Sink::bytes(&mut out), Sink::bytes(&mut err)) };
                    if code == abi::OK { Ok(out) } else { Err(anyhow!("{}", String::from_utf8_lossy(&err))) }
                })
                .await;
            match r {
                Ok(out) => return mistarcs_core::backend::parse_delete_failures(&out),
                // an older plugin: delete one by one from now on
                Err(e) if format!("{e:#}").contains("has no operation") => self.batch.store(false, Ordering::Relaxed),
                Err(e) => return targets.iter().map(|t| (t.locator.clone(), format!("{}: {e:#}", self.inner.plugin.kind))).collect(),
            }
        }
        mistarcs_core::backend::delete_each(self, targets).await
    }

    async fn delete(&self, locator: &str) -> Result<()> {
        let locator = locator.to_string();
        self.call(move |i| {
            let mut err = Vec::new();
            let code = unsafe { (i.plugin.vt().delete)(i.node, Slice::of(locator.as_bytes()), Sink::bytes(&mut err)) };
            if code == abi::NOT_FOUND {
                return Ok(());
            }
            check(i.plugin.kind, code, &err)
        })
        .await
    }

    async fn list(&self) -> Result<Vec<String>> {
        if !self.caps.can_list {
            bail!("{} does not support listing", self.kind());
        }
        self.call(move |i| {
            let (mut items, mut err) = (Vec::new(), Vec::new());
            let code = unsafe { (i.plugin.vt().list)(i.node, Sink::items(&mut items), Sink::bytes(&mut err)) };
            check(i.plugin.kind, code, &err)?;
            items.into_iter().map(|b| utf8(i.plugin.kind, b)).collect()
        })
        .await
    }
}
