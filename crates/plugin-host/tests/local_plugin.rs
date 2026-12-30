//! Loads the real local plugin (plugins/storage-local) as a native library and as WASM.

use std::path::{Path, PathBuf};
use std::process::Command;

use bytes::Bytes;
use mistarcs_backends::{Options, ProxyConfig};
use mistarcs_plugin_host::{Connectors, PluginDirs, PluginState};

/// Builds the example plugin (in its own target directory, so this does not
/// wait for the lock of the running `cargo test`) and returns the library.
fn plugin_library() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = root.join("target").join("plugin-test");
    let status = Command::new(env!("CARGO"))
        .args(["build", "-q", "-p", "mistarcs-plugin-local", "--target-dir"])
        .arg(&target)
        .current_dir(&root)
        .status()
        .expect("cargo");
    assert!(status.success(), "building the example plugin failed");
    let name = format!("{}storage_local.{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_EXTENSION);
    target.join("debug").join(name)
}

/// A fresh directory with the plugin in `plugins/`; returns (root, file name).
fn setup(tag: &str) -> (PathBuf, String) {
    let root = std::env::temp_dir().join(format!("mistarcs-plugin-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("plugins")).unwrap();
    let lib = plugin_library();
    let name = lib.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::copy(&lib, root.join("plugins").join(&name)).unwrap();
    (root, name)
}

fn opts(path: &Path) -> Options {
    [("path".to_string(), path.display().to_string())].into_iter().collect()
}

fn official(root: &Path) -> PluginDirs {
    PluginDirs { official: vec![root.join("plugins")], user: None }
}

fn own(root: &Path) -> PluginDirs {
    PluginDirs { official: vec![], user: Some(root.join("plugins")) }
}

#[tokio::test(flavor = "multi_thread")]
async fn official_plugin_loads_without_activation_and_round_trips() {
    let (root, _) = setup("official");
    let c = Connectors::load(&official(&root), &[], false);
    let f = &c.files()[0];
    assert!(f.official);
    assert!(matches!(f.state, PluginState::Loaded), "{:?}", c.files());
    assert!(c.is_known("local"));

    let data_dir = root.join("data");
    let node = c.build("local", &opts(&data_dir), &ProxyConfig::default()).unwrap();
    assert_eq!(node.kind(), "local");
    assert!(node.capabilities().can_list);

    let key = "6f9b1c2e-0000-4000-8000-000000000001";
    let locator = node.put(key, Bytes::from_static(b"fragment bytes")).await.unwrap();
    assert_eq!(locator, key);
    assert!(data_dir.join(key).is_file(), "the host wrote the file into the granted directory");
    assert_eq!(&node.get(&locator).await.unwrap()[..], b"fragment bytes");
    assert!(node.exists(&locator).await.unwrap());
    assert_eq!(node.list().await.unwrap(), vec![key.to_string()]);
    // the plugin says nothing about space: the host answers for the drive
    let q = node.quota().await.unwrap().expect("the drive of the granted directory");
    assert!(q.total.unwrap() > 0 && q.free_bytes().unwrap() <= q.total.unwrap(), "{q:?}");
    node.delete(&locator).await.unwrap();
    assert!(!node.exists(&locator).await.unwrap());
    assert!(node.get(&locator).await.is_err());
}

#[test]
fn own_plugin_loads_only_when_activated() {
    let (root, name) = setup("own");
    let inactive = Connectors::load(&own(&root), &[], false);
    assert!(matches!(inactive.files()[0].state, PluginState::Inactive));
    assert!(!inactive.files()[0].official);
    assert!(inactive.files()[0].manifest.is_none(), "an inactive plugin is never loaded");
    // nothing provides "local" then: the program has no connectors of its own
    assert!(!inactive.is_known("local"));
    let err = inactive.build("local", &Options::new(), &ProxyConfig::default()).err().unwrap().to_string();
    assert!(err.contains("no plugin for node kind 'local'") && err.contains("storage_local"), "{err}");

    let active = Connectors::load(&own(&root), &[name.to_uppercase()], false);
    assert!(matches!(active.files()[0].state, PluginState::Loaded));
}

#[test]
fn official_wins_over_own_plugin_of_the_same_kind() {
    let (root, name) = setup("both");
    std::fs::create_dir_all(root.join("mine")).unwrap();
    std::fs::copy(root.join("plugins").join(&name), root.join("mine").join(&name)).unwrap();
    let dirs = PluginDirs { official: vec![root.join("plugins")], user: Some(root.join("mine")) };
    let c = Connectors::load(&dirs, &[name], false);
    let official = c.files().iter().find(|f| f.official).unwrap();
    let own = c.files().iter().find(|f| !f.official).unwrap();
    assert!(matches!(official.state, PluginState::Loaded));
    assert!(matches!(&own.state, PluginState::Failed(m) if m.contains("already provided")), "{:?}", own.state);
}

#[tokio::test(flavor = "multi_thread")]
async fn path_escape_is_refused() {
    let (root, _) = setup("escape");
    let c = Connectors::load(&official(&root), &[], false);
    let node = c.build("local", &opts(&root.join("data")), &ProxyConfig::default()).unwrap();
    let err = node.put("../escape", Bytes::from_static(b"x")).await.unwrap_err().to_string();
    assert!(err.contains("not allowed"), "{err}");
    assert!(!root.join("escape").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_required_option_and_identity_fingerprint() {
    let (root, _) = setup("opts");
    let c = Connectors::load(&official(&root), &[], false);
    let err = c.build("local", &Options::new(), &ProxyConfig::default()).err().unwrap().to_string();
    assert!(err.contains("missing option 'path'"), "{err}");
    // `path` is an identity option: different folders, different fingerprints
    assert_ne!(c.fingerprint("local", &opts(&root.join("a"))), c.fingerprint("local", &opts(&root.join("b"))));
    // the kinds that used to be built in keep their old fingerprints (nodes
    // and manifests from before stay valid)
    let o = opts(&root.join("a"));
    assert_eq!(c.fingerprint("local", &o), mistarcs_backends::fingerprint("local", &o));
}

/// Builds the same example plugin as WASM.
fn wasm_module() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = root.join("target").join("plugin-test");
    let status = Command::new(env!("CARGO"))
        .args(["build", "-q", "-p", "mistarcs-plugin-local", "--target", "wasm32-unknown-unknown", "--target-dir"])
        .arg(&target)
        .current_dir(&root)
        .status()
        .expect("cargo");
    assert!(status.success(), "building the example plugin as WASM failed (rustup target add wasm32-unknown-unknown)");
    target.join("wasm32-unknown-unknown").join("debug").join("storage_local.wasm")
}

#[tokio::test(flavor = "multi_thread")]
async fn wasm_plugin_round_trips_in_the_sandbox() {
    let root = std::env::temp_dir().join(format!("mistarcs-plugin-test-wasm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("plugins")).unwrap();
    std::fs::copy(wasm_module(), root.join("plugins").join("storage_local.wasm")).unwrap();

    let c = Connectors::load(&official(&root), &[], false);
    let f = &c.files()[0];
    assert!(f.wasm && f.official);
    assert!(matches!(f.state, PluginState::Loaded), "{:?}", c.files());

    let data_dir = root.join("data");
    let node = c.build("local", &opts(&data_dir), &ProxyConfig::default()).unwrap();
    assert!(node.capabilities().can_list);
    let key = "6f9b1c2e-0000-4000-8000-0000000000aa";
    assert_eq!(node.put(key, Bytes::from(vec![7u8; 300_000])).await.unwrap(), key);
    assert!(data_dir.join(key).is_file());
    assert_eq!(node.get(key).await.unwrap().len(), 300_000);
    assert!(node.exists(key).await.unwrap());
    assert_eq!(node.list().await.unwrap(), vec![key.to_string()]);
    // several calls at the same time: served by a pool of instances
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let n = node.clone();
            tokio::spawn(async move { n.get(key).await })
        })
        .collect();
    for t in tasks {
        assert_eq!(t.await.unwrap().unwrap().len(), 300_000);
    }
    // the WASM plugin has no quota: the host answers for the drive
    let q = node.quota().await.unwrap().expect("the drive of the granted directory");
    assert!(q.total.unwrap() > 0, "{q:?}");
    node.delete(key).await.unwrap();
    assert!(!node.exists(key).await.unwrap());
    // the host's rules apply to WASM plugins too
    let err = node.put("../escape", Bytes::from_static(b"x")).await.unwrap_err().to_string();
    assert!(err.contains("not allowed"), "{err}");
}

#[test]
fn privacy_mode_prefers_wasm_over_native_of_the_same_kind() {
    let (root, name) = setup("prefer");
    std::fs::copy(wasm_module(), root.join("plugins").join("storage_local.wasm")).unwrap();
    let pick = |prefer_wasm| {
        let c = Connectors::load(&official(&root), &[], prefer_wasm);
        c.files().iter().find(|f| matches!(f.state, PluginState::Loaded)).map(|f| f.wasm).unwrap()
    };
    assert!(!pick(false), "normally the native {name} wins");
    assert!(pick(true), "in privacy mode the sandboxed .wasm wins");
}
