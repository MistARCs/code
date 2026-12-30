//! Formatting results for people: sizes, download summaries, exit codes.

use crate::*;

/// A file's problems, one line per node and kind (not one per fragment).
pub(crate) fn problem_lines(problems: &[mistarcs_core::engine::ShardProblem]) -> Vec<String> {
    use mistarcs_core::engine::ShardState;
    let mut groups: Vec<((String, String), usize)> = Vec::new();
    for p in problems {
        let what = match &p.state {
            ShardState::Ok => continue,
            ShardState::Missing => "missing".to_string(),
            ShardState::Corrupt(m) => format!("corrupt ({m})"),
            ShardState::Unreachable(m) => format!("unreachable ({m})"),
        };
        let key = (p.node.clone(), what);
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, n)) => *n += 1,
            None => groups.push((key, 1)),
        }
    }
    groups.into_iter().map(|((node, what), n)| format!("{node}: {} {what}", count(n, "fragment", "fragments"))).collect()
}

/// "1 file", "2 files".
pub(crate) fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A time for listings: local date and minute.
pub(crate) fn local_time(unix: u64) -> String {
    chrono::DateTime::from_timestamp(unix as i64, 0)
        .filter(|_| unix > 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "-".repeat(16))
}

/// A local date (YYYY-MM-DD).
pub(crate) fn local_date(unix: u64) -> String {
    chrono::DateTime::from_timestamp(unix as i64, 0).map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d").to_string()).unwrap_or_default()
}

pub(crate) fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{bytes} B") } else { format!("{v:.1} {}", UNITS[u]) }
}

/// Human readable summary of a download: total speed and work per node.
/// Time, speed and one line per storage after an upload.
pub(crate) fn describe_upload(r: &mistarcs_core::UploadReport, size: u64) -> String {
    let secs = (r.elapsed_ms as f64 / 1000.0).max(0.001);
    let mut s = format!("{secs:.1} s, {}/s", human((size as f64 / secs) as u64));
    for (name, n) in &r.nodes {
        s.push('\n');
        s.push_str(&crate::live::node_line(mistarcs_core::TransferKind::Upload, name, n));
    }
    s
}

/// Time and one line per storage after a deletion.
pub(crate) fn describe_delete(r: &mistarcs_core::DeleteReport) -> String {
    let secs = (r.elapsed_ms as f64 / 1000.0).max(0.001);
    let total: usize = r.nodes.values().map(|n| n.fragments + n.failed).sum();
    let mut s = format!("{secs:.1} s, {total} fragments, {:.0}/s", total as f64 / secs);
    for (name, n) in &r.nodes {
        s.push('\n');
        s.push_str(&crate::live::node_line(mistarcs_core::TransferKind::Delete, name, n));
    }
    s
}

pub(crate) fn describe_download(r: &DownloadReport, size: u64) -> String {
    let secs = (r.elapsed_ms as f64 / 1000.0).max(0.001);
    let mut s = format!(
        "{:.1} s, {}/s{}{}",
        secs,
        human((size as f64 / secs) as u64),
        if r.speed_test { ", speed test on first segment" } else { "" },
        if r.hedged > 0 { format!(", {} hedged requests", r.hedged) } else { String::new() }
    );
    for (name, nd) in &r.nodes {
        let mut flags = Vec::new();
        if nd.slow {
            flags.push("slow".to_string());
        }
        if nd.dead {
            flags.push("failed".to_string());
        }
        if nd.cancelled > 0 {
            flags.push(format!("{} cancelled", nd.cancelled));
        }
        s.push_str(&format!(
            "\n  {:<14} {:>4} fragments {:>10}  {:>12} x{}  {}",
            name,
            nd.fragments,
            human(nd.bytes),
            nd.bps.map(|b| format!("{}/s", human(b as u64))).unwrap_or_else(|| "-".into()),
            nd.streams,
            flags.join(", ")
        ));
    }
    s
}

pub(crate) fn report_code(r: &OpReport) -> u8 {
    if r.failed.is_empty() { 0 } else { 2 }
}

/// From this share in use on, a storage is reported as nearly full.
pub(crate) const NEARLY_FULL: f64 = 0.90;

/// A storage's space for the node table: "1.2G free of 15G (92%)".
pub(crate) fn space(q: &mistarcs_core::Quota) -> String {
    if q.unlimited {
        return match q.used {
            Some(u) => format!("{} used, unlimited", human(u)),
            None => "unlimited".into(),
        };
    }
    let pct = q.used_share().map(|s| format!(" ({:.0}%)", s * 100.0)).unwrap_or_default();
    match (q.free_bytes(), q.total) {
        (Some(f), Some(t)) => format!("{} free of {}{pct}", human(f), human(t)),
        (Some(f), None) => format!("{} free", human(f)),
        (None, _) => match q.used_bytes() {
            Some(u) => format!("{} used, no quota", human(u)),
            None => "no quota".into(),
        },
    }
}

/// The quota as JSON (bytes; null where the storage does not say).
pub(crate) fn quota_json(q: &mistarcs_core::Quota) -> serde_json::Value {
    serde_json::json!({ "total": q.total, "used": q.used_bytes(), "free": q.free_bytes(), "used_share": q.used_share(), "unlimited": q.unlimited })
}
