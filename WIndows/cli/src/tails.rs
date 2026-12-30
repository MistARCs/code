//! Tails, the amnesic live system: it routes all traffic through Tor and
//! lets only its desktop user `amnesia` (and some system users) reach Tor's
//! SOCKS port; root is refused by its firewall.

use std::sync::OnceLock;

/// Tor's SOCKS port in Tails (and Tor's default elsewhere).
pub(crate) const TOR_SOCKS: &str = "127.0.0.1:9050";

/// Whether this runs in Tails (`ID=tails` in /etc/os-release).
pub(crate) fn is_tails() -> bool {
    static TAILS: OnceLock<bool> = OnceLock::new();
    *TAILS.get_or_init(|| cfg!(target_os = "linux") && std::fs::read_to_string("/etc/os-release").is_ok_and(|t| os_release_is_tails(&t)))
}

fn os_release_is_tails(text: &str) -> bool {
    text.lines().any(|l| l.trim().strip_prefix("ID=").is_some_and(|v| v.trim().trim_matches('"').eq_ignore_ascii_case("tails")))
}

/// Whether the program runs as root (Linux: the effective user id in
/// /proc/self/status).
pub(crate) fn running_as_root() -> bool {
    cfg!(target_os = "linux") && std::fs::read_to_string("/proc/self/status").is_ok_and(|t| effective_uid(&t) == Some(0))
}

fn effective_uid(status: &str) -> Option<u32> {
    // "Uid:	real	effective	saved	filesystem"
    status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|ids| ids.split_whitespace().nth(1)).and_then(|e| e.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tails_is_recognised_by_its_os_release() {
        let tails = "NAME=\"Tails\"\nID=\"tails\"\nID_LIKE=\"debian\"\nVERSION=\"7.19.1\"\nTAILS_GIT_TAG=\"7.19.1\"\n";
        assert!(os_release_is_tails(tails));
        assert!(os_release_is_tails("ID=tails\n"));
        assert!(!os_release_is_tails("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n"));
        assert!(!os_release_is_tails("ID_LIKE=tails\nID=debian\n"), "only ID counts");
    }

    #[test]
    fn the_effective_user_id_is_read() {
        let status = "Name:\tmistarcs\nUmask:\t0022\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(effective_uid(status), Some(0), "the second field is the effective id");
        assert_eq!(effective_uid("Uid:\t1000\t1000\t1000\t1000\n"), Some(1000));
        assert_eq!(effective_uid("Name:\tx\n"), None);
    }
}
