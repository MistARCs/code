//! Storage plugin `local`: keeps fragments as files in a local directory.
//!
//! It never touches the file system itself: it asks the host, which only allows
//! flat file names inside the directory granted to the node (option `path`).
//! Same layout, option and fingerprint as the former built-in `local`, which it
//! replaces. This is also the smallest complete plugin and a template for your
//! own.

use mistarcs_plugin_sdk::*;

struct Local {
    host: Host,
}

impl StorageConnector for Local {
    fn manifest() -> Manifest {
        Manifest::new("local", "Local folder", env!("CARGO_PKG_VERSION"), Class::Professional)
            .need(Need::Fs)
            .option("path", &["required", "identity"], "directory that holds the fragments")
            .describe("Stores fragments as files in a local directory (also on a USB stick or a NAS mount).")
    }

    fn open(host: Host, _options: &Options) -> Result<Self> {
        // the host has already checked `path` and created the directory
        Ok(Self { host })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: None, can_list: true, streams: 8 }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        self.host.fs_write(key, data)?;
        Ok(key.to_string())
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        self.host.fs_read(locator)
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        self.host.fs_exists(locator)
    }

    fn delete(&self, locator: &str) -> Result<()> {
        self.host.fs_delete(locator)
    }

    fn list(&self) -> Result<Vec<String>> {
        self.host.fs_list()
    }
}

export_storage_plugin!(Local);
