//! Progress on the terminal: during an upload, download or deletion a table with one
//! line per storage, redrawn in place and removed at the end (the command
//! then prints its summary); one progress line for every other long step.
//! Nothing is drawn when stderr is not a terminal.

use std::io::{IsTerminal, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mistarcs_core::engine::ProgressFn;
use mistarcs_core::{NodeTransfer, Progress, TransferKind, TransferState};

use crate::*;

/// Shortest pause between two redraws of the table.
const REDRAW: Duration = Duration::from_millis(150);

#[derive(Default)]
struct Screen {
    /// lines of the table currently on the screen
    lines: usize,
    last: Option<Instant>,
}

/// The progress printer for an engine.
pub(crate) fn printer() -> ProgressFn {
    let tables = std::io::stderr().is_terminal() && enable_vt();
    let screen = Mutex::new(Screen::default());
    Arc::new(move |p| {
        let mut screen = screen.lock().unwrap_or_else(|e| e.into_inner());
        match p {
            Progress::Transfer(t) => {
                if tables {
                    draw(&mut screen, &t);
                } else if std::io::stderr().is_terminal() {
                    // no cursor control: one line, as for other steps
                    let unit = if t.kind == TransferKind::Delete { "fragment" } else { "segment" };
                    line(&format!("{}: {unit} {}/{}", kind_name(t.kind), t.done, t.total), t.done == t.total);
                }
            }
            Progress::Task { what, done, total } => line(&format!("{what} {done}/{total}"), done == total),
        }
    })
}

/// One progress line, rewritten in place.
fn line(text: &str, finished: bool) {
    // padded, so a shorter line fully covers the previous one
    eprint!("\r{text:<48}");
    if finished {
        eprintln!();
    }
    let _ = std::io::stderr().flush();
}

fn draw(screen: &mut Screen, t: &TransferState) {
    let finished = t.done >= t.total;
    if !finished && screen.last.is_some_and(|l| l.elapsed() < REDRAW) {
        return;
    }
    screen.last = Some(Instant::now());
    let mut out = String::new();
    if screen.lines > 0 {
        // back to the first line of the table, clear everything below
        out.push_str(&format!("\x1b[{}F\x1b[0J", screen.lines));
    }
    if finished {
        // the command prints its own summary
        screen.lines = 0;
    } else {
        let rows = table(t);
        screen.lines = rows.len();
        for r in rows {
            out.push_str(&r);
            out.push('\n');
        }
    }
    eprint!("{out}");
    let _ = std::io::stderr().flush();
}

fn kind_name(kind: TransferKind) -> &'static str {
    match kind {
        TransferKind::Upload => "upload",
        TransferKind::Download => "download",
        TransferKind::Delete => "delete",
    }
}

/// Header and one line per storage.
fn table(t: &TransferState) -> Vec<String> {
    let secs = (t.elapsed_ms as f64 / 1000.0).max(0.001);
    let header = if t.kind == TransferKind::Delete {
        format!("{:<8} {secs:>6.1} s  {}/{} fragments, {:.0}/s", "delete", t.done, t.total, t.done as f64 / secs)
    } else {
        // what actually went over the wire, all storages together
        let moved: u64 = t.nodes.iter().map(|(_, n)| n.bytes).sum();
        format!(
            "{:<8} {secs:>6.1} s  segment {}/{}  {} {}, {}/s",
            kind_name(t.kind),
            t.done,
            t.total,
            if t.kind == TransferKind::Upload { "sent" } else { "received" },
            human(moved),
            human((moved as f64 / secs) as u64)
        )
    };
    let mut rows = vec![header];
    rows.extend(t.nodes.iter().map(|(name, n)| node_line(t.kind, name, n)));
    rows
}

/// `  gd       40/83 fragments   53.3 MiB     1.4 MiB/s x4  slow`, or for a
/// deletion `  gd      120/247 fragments      30.0/s x4  3 failed`
pub(crate) fn node_line(kind: TransferKind, name: &str, n: &NodeTransfer) -> String {
    let count = match n.planned {
        Some(p) => format!("{}/{p}", n.fragments),
        None => n.fragments.to_string(),
    };
    let mut flags = Vec::new();
    if n.slow {
        flags.push("slow".to_string());
    }
    if n.dead {
        flags.push("failed".to_string());
    }
    if n.failed > 0 {
        flags.push(format!("{} failed", n.failed));
    }
    let line = if kind == TransferKind::Delete {
        let rate = n.bps.map(|r| format!("{r:.1}/s")).unwrap_or_else(|| "-".into());
        format!("  {name:<14} {count:>9} fragments  {rate:>10} x{}  {}", n.streams, flags.join(", "))
    } else {
        format!(
            "  {name:<14} {count:>9} fragments {:>10}  {:>12} x{}  {}",
            human(n.bytes),
            n.bps.map(|b| format!("{}/s", human(b as u64))).unwrap_or_else(|| "-".into()),
            n.streams,
            flags.join(", ")
        )
    };
    line.trim_end().to_string()
}

/// Switches on cursor control for the Windows console (always on elsewhere).
#[cfg(windows)]
fn enable_vt() -> bool {
    use windows_sys::Win32::System::Console::{ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, SetConsoleMode};
    // SAFETY: plain console calls on this process's own stderr handle
    unsafe {
        let handle = GetStdHandle(STD_ERROR_HANDLE);
        let mut mode = 0;
        GetConsoleMode(handle, &mut mode) != 0 && (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 || SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0)
    }
}

#[cfg(not(windows))]
fn enable_vt() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_lines() {
        let up = NodeTransfer { fragments: 40, planned: Some(83), bytes: 53 << 20, bps: Some(1.5 * 1048576.0), streams: 4, ..Default::default() };
        let l = node_line(TransferKind::Upload, "gd", &up);
        assert!(l.starts_with("  gd ") && l.contains("40/83 fragments") && l.contains("53.0 MiB") && l.contains("1.5 MiB/s x4"), "{l}");
        let down = NodeTransfer { fragments: 7, bytes: 0, streams: 1, slow: true, dead: true, ..Default::default() };
        let l = node_line(TransferKind::Download, "mail", &down);
        assert!(l.contains(" 7 fragments") && l.contains("-") && l.ends_with("slow, failed"), "{l}");
    }
}
