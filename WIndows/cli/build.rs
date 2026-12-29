//! Build info for `mistarcs --version`: commit, branch, uncommitted changes
//! and the build date (UTC). Without git (e.g. a source archive) it says so.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|s| !s.is_empty())
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn date(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn main() {
    let version = env!("CARGO_PKG_VERSION");
    let commit = git(&["rev-parse", "--short", "HEAD"]);
    let branch = git(&["rev-parse", "--abbrev-ref", "HEAD"]);
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).is_some();
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (y, m, d) = date((secs / 86_400) as i64);
    let built = format!("{y:04}-{m:02}-{d:02}");
    let source = match (branch, commit) {
        (Some(b), Some(c)) => format!("{b} {c}{}", if dirty { "+dirty" } else { "" }),
        _ => "no git".to_string(),
    };
    println!("cargo:rustc-env=MISTARCS_VERSION={version} ({source}, built {built})");
    println!("cargo:rustc-env=MISTARCS_COMMIT={source}");
    println!("cargo:rustc-env=MISTARCS_BUILT={built}");
    // build again when the commit, the branch or the staged state changes,
    // or any source of the workspace
    for p in ["../../.git/HEAD", "../../.git/index", "../../.git/refs", "src", "../../crates", "../../Cargo.toml"] {
        println!("cargo:rerun-if-changed={p}");
    }
}
