//! Variables from an env file (`KEY=VALUE` lines), for `env:` option values.
//!
//! `mistarcs oauth` writes refresh tokens into such a file; the program
//! loads it at start (`<home>/secrets.env`, or `--env-file`) into this store,
//! without touching the process environment. Lookups ask the real
//! environment first, then the file.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context, Result};

static FILE: OnceLock<BTreeMap<String, String>> = OnceLock::new();

/// A variable: from the environment, else from the loaded env file.
pub fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().or_else(|| FILE.get()?.get(name).cloned())
}

/// Parses `KEY=VALUE` lines (`#` comments, optional quotes around the value).
pub fn parse(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim();
            let v = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v);
            out.insert(k.trim().to_string(), v.to_string());
        }
    }
    out
}

/// Loads an env file once per process (later calls are ignored). A missing
/// file is not an error unless `required`.
pub fn load(path: &Path, required: bool) -> Result<usize> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let vars = parse(&text);
    let n = vars.len();
    let _ = FILE.set(vars);
    Ok(n)
}

/// Sets `name` in an env file: replaces its line or appends one; other lines
/// stay as they are. The file is created if needed (owner-only on Unix).
pub fn store(path: &Path, name: &str, value: &str) -> Result<()> {
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || value.contains(['\n', '\r']) {
        anyhow::bail!("invalid variable '{name}'");
    }
    let old = std::fs::read_to_string(path).unwrap_or_default();
    let mut lines: Vec<String> = Vec::new();
    let mut done = false;
    for line in old.lines() {
        let key = line.trim().strip_prefix("export ").unwrap_or(line.trim()).split_once('=').map(|(k, _)| k.trim());
        if key == Some(name) {
            if !done {
                lines.push(format!("{name}={value}"));
                done = true;
            }
        } else {
            lines.push(line.to_string());
        }
    }
    if !done {
        lines.push(format!("{name}={value}"));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    std::fs::write(path, lines.join("\n") + "\n").with_context(|| format!("cannot write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_store() {
        let dir = std::env::temp_dir().join(format!("mistarcs-secrets-{}", std::process::id()));
        let path = dir.join("secrets.env");
        let _ = std::fs::remove_dir_all(&dir);
        store(&path, "A_TOKEN", "one").unwrap();
        std::fs::write(&path, std::fs::read_to_string(&path).unwrap() + "# keep me\nexport B=\"two\"\n").unwrap();
        store(&path, "A_TOKEN", "three").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let vars = parse(&text);
        assert_eq!(vars.get("A_TOKEN").map(String::as_str), Some("three"));
        assert_eq!(vars.get("B").map(String::as_str), Some("two"));
        assert!(text.contains("# keep me"));
        assert_eq!(text.matches("A_TOKEN=").count(), 1);
        assert!(store(&path, "BAD NAME", "x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
