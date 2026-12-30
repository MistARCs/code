//! The IMAP plugin signing in with OAuth (SASL XOAUTH2), loaded by the host,
//! against a stand-in IMAP server and a stand-in token endpoint on 127.0.0.1.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use mistarcs_backends::{Options, ProxyConfig};
use mistarcs_plugin_host::{Connectors, PluginDirs};
use mistarcs_plugin_sdk::util::base64_decode;

const USER: &str = "me@example.com";

/// Builds the IMAP plugin in its own target directory; returns the library.
fn plugin_library() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = root.join("target").join("plugin-test");
    let status = Command::new(env!("CARGO"))
        .args(["build", "-q", "-p", "mistarcs-plugin-imap", "--target-dir"])
        .arg(&target)
        .current_dir(&root)
        .status()
        .expect("cargo");
    assert!(status.success(), "building the IMAP plugin failed");
    let name = format!("{}storage_imap.{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_EXTENSION);
    target.join("debug").join(name)
}

fn connectors(tag: &str) -> Connectors {
    let root = std::env::temp_dir().join(format!("mistarcs-imap-oauth-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("plugins")).unwrap();
    let lib = plugin_library();
    std::fs::copy(&lib, root.join("plugins").join(lib.file_name().unwrap())).unwrap();
    let c = Connectors::load(&PluginDirs { official: vec![root.join("plugins")], user: None }, &[], false);
    assert!(c.is_known("imap"), "{:?}", c.files());
    c
}

// ---------------------------------------------------------------------------
// stand-in token endpoint

/// Hands out `at-N` / `rt-N`; accepts only the refresh token it issued last.
struct TokenServer {
    url: String,
    calls: Arc<AtomicUsize>,
}

fn token_server() -> TokenServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/token", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    std::thread::spawn(move || {
        let mut current = "rt-0".to_string();
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            let form: BTreeMap<String, String> = String::from_utf8(body)
                .unwrap()
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_string(), v.replace("%20", " ").replace("%2F", "/").replace("%3A", ":")))
                .collect();
            let ok = form.get("grant_type").map(String::as_str) == Some("refresh_token")
                && form.get("client_id").map(String::as_str) == Some("test-client")
                && form.get("scope").is_some_and(|s| s.contains("IMAP.AccessAsUser.All"))
                && form.get("refresh_token") == Some(&current);
            let (status, json) = if ok {
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                current = format!("rt-{n}");
                ("200 OK", format!(r#"{{"access_token":"at-{n}","refresh_token":"{current}","expires_in":3600}}"#))
            } else {
                ("400 Bad Request", r#"{"error":"invalid_grant","error_description":"unknown refresh token"}"#.to_string())
            };
            let resp = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}", json.len());
            let _ = conn.write_all(resp.as_bytes());
        }
    });
    TokenServer { url, calls }
}

// ---------------------------------------------------------------------------
// stand-in IMAP server

#[derive(Default)]
struct Mailbox {
    folders: HashSet<String>,
    /// (uid, raw message, deleted flag)
    messages: Vec<(u32, Vec<u8>, bool)>,
    next_uid: u32,
}

struct ImapServer {
    port: u16,
    /// tokens the server takes
    accepted: Arc<Mutex<HashSet<String>>>,
    /// tokens it was offered, in order
    offered: Arc<Mutex<Vec<String>>>,
    logins: Arc<AtomicUsize>,
    /// open sessions answer their next command with BYE
    revoke: Arc<AtomicBool>,
}

fn imap_server(sasl_ir: bool) -> ImapServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let s = ImapServer {
        port,
        accepted: Arc::new(Mutex::new(HashSet::new())),
        offered: Arc::new(Mutex::new(Vec::new())),
        logins: Arc::new(AtomicUsize::new(0)),
        revoke: Arc::new(AtomicBool::new(false)),
    };
    let mailbox = Arc::new(Mutex::new(Mailbox { next_uid: 1, ..Default::default() }));
    let (accepted, offered, logins, revoke) = (s.accepted.clone(), s.offered.clone(), s.logins.clone(), s.revoke.clone());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { continue };
            let (mb, acc, off, lg, rv) = (mailbox.clone(), accepted.clone(), offered.clone(), logins.clone(), revoke.clone());
            let born_revoked = rv.load(Ordering::SeqCst);
            std::thread::spawn(move || {
                let _ = session(conn, sasl_ir, &mb, &acc, &off, &lg, &rv, born_revoked);
            });
        }
    });
    s
}

fn quoted_strings(s: &str) -> Vec<String> {
    s.split('"').skip(1).step_by(2).map(str::to_string).collect()
}

fn subject(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).lines().find_map(|l| l.strip_prefix("Subject: ")).unwrap_or("").to_string()
}

#[allow(clippy::too_many_arguments)]
fn session(
    conn: TcpStream,
    sasl_ir: bool,
    mb: &Mutex<Mailbox>,
    accepted: &Mutex<HashSet<String>>,
    offered: &Mutex<Vec<String>>,
    logins: &AtomicUsize,
    revoke: &AtomicBool,
    born_revoked: bool,
) -> std::io::Result<()> {
    let mut out = conn.try_clone()?;
    let mut r = BufReader::new(conn);
    out.write_all(b"* OK stand-in ready\r\n")?;
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let l = line.trim_end().to_string();
        let (tag, cmd) = l.split_once(' ').unwrap_or((&l, ""));
        let upper = cmd.to_ascii_uppercase();
        if revoke.load(Ordering::SeqCst) && !born_revoked {
            out.write_all(b"* BYE session revoked\r\n")?;
            return Ok(());
        }
        let reply = if upper == "CAPABILITY" {
            let ir = if sasl_ir { " SASL-IR" } else { "" };
            out.write_all(format!("* CAPABILITY IMAP4rev1 AUTH=XOAUTH2 QUOTA{ir}\r\n").as_bytes())?;
            "OK done".to_string()
        } else if upper.starts_with("GETQUOTAROOT") {
            // 3 MiB used of 1 GiB, counted in KiB
            let name = quoted_strings(cmd).into_iter().next().unwrap_or_default();
            out.write_all(format!("* QUOTAROOT \"{name}\" \"\"\r\n* QUOTA \"\" (STORAGE 3072 1048576)\r\n").as_bytes())?;
            "OK quota".to_string()
        } else if upper.starts_with("LOGIN") {
            logins.fetch_add(1, Ordering::SeqCst);
            "NO passwords are not taken here".to_string()
        } else if upper.starts_with("AUTHENTICATE XOAUTH2") {
            let ir = match cmd.split_whitespace().nth(2) {
                Some(ir) => ir.to_string(),
                None => {
                    out.write_all(b"+ \r\n")?;
                    let mut ir = String::new();
                    r.read_line(&mut ir)?;
                    ir.trim_end().to_string()
                }
            };
            let decoded = String::from_utf8(base64_decode(&ir).unwrap_or_default()).unwrap_or_default();
            let token = decoded
                .strip_prefix(&format!("user={USER}\x01auth=Bearer "))
                .and_then(|rest| rest.strip_suffix("\x01\x01"))
                .unwrap_or("")
                .to_string();
            offered.lock().unwrap().push(token.clone());
            if accepted.lock().unwrap().contains(&token) {
                "OK signed in".to_string()
            } else {
                // the XOAUTH2 failure answer; the client ends it with an empty line
                out.write_all(b"+ eyJzdGF0dXMiOiI0MDEiLCJzY2hlbWVzIjoiQmVhcmVyIn0=\r\n")?;
                let mut empty = String::new();
                r.read_line(&mut empty)?;
                assert_eq!(empty, "\r\n", "the client ends a refused exchange with an empty line");
                "NO AUTHENTICATE failed".to_string()
            }
        } else if upper.starts_with("SELECT") || upper.starts_with("CREATE") {
            let name = quoted_strings(cmd).into_iter().next().unwrap_or_default();
            let mut m = mb.lock().unwrap();
            if upper.starts_with("CREATE") {
                m.folders.insert(name);
                "OK created".into()
            } else if m.folders.contains(&name) {
                "OK selected".into()
            } else {
                "NO no such folder".into()
            }
        } else if upper.starts_with("APPEND") {
            let n: usize = cmd.rsplit('{').next().unwrap().trim_end_matches('}').parse().unwrap();
            out.write_all(b"+ go ahead\r\n")?;
            let mut msg = vec![0u8; n + 2];
            r.read_exact(&mut msg)?;
            msg.truncate(n);
            let mut m = mb.lock().unwrap();
            let uid = m.next_uid;
            m.next_uid += 1;
            m.messages.push((uid, msg, false));
            "OK appended".into()
        } else if upper == "NOOP" || upper == "LOGOUT" {
            "OK".into()
        } else if upper.starts_with("UID SEARCH") {
            let m = mb.lock().unwrap();
            let wanted = quoted_strings(cmd);
            let uids: Vec<String> = m
                .messages
                .iter()
                .filter(|(_, raw, _)| upper.ends_with("ALL") || wanted.contains(&subject(raw)))
                .map(|(u, _, _)| u.to_string())
                .collect();
            out.write_all(format!("* SEARCH {}\r\n", uids.join(" ")).trim_end().as_bytes())?;
            out.write_all(b"\r\n")?;
            "OK searched".into()
        } else if upper.starts_with("UID FETCH") {
            let m = mb.lock().unwrap();
            let set: Vec<u32> = cmd.split_whitespace().nth(2).unwrap().split(',').filter_map(|u| u.parse().ok()).collect();
            for (uid, raw, _) in m.messages.iter().filter(|(u, _, _)| set.contains(u)) {
                let part = if upper.contains("HEADER.FIELDS") { format!("Subject: {}\r\n\r\n", subject(raw)).into_bytes() } else { raw.clone() };
                out.write_all(format!("* {uid} FETCH (UID {uid} BODY[] {{{}}}\r\n", part.len()).as_bytes())?;
                out.write_all(&part)?;
                out.write_all(b")\r\n")?;
            }
            "OK fetched".into()
        } else if upper.starts_with("UID STORE") {
            let mut m = mb.lock().unwrap();
            let set: Vec<u32> = cmd.split_whitespace().nth(2).unwrap().split(',').filter_map(|u| u.parse().ok()).collect();
            for msg in m.messages.iter_mut().filter(|(u, _, _)| set.contains(u)) {
                msg.2 = true;
            }
            "OK stored".into()
        } else if upper == "EXPUNGE" {
            mb.lock().unwrap().messages.retain(|(_, _, deleted)| !deleted);
            "OK expunged".into()
        } else {
            "BAD unknown command".into()
        };
        out.write_all(format!("{tag} {reply}\r\n").as_bytes())?;
    }
}

fn oauth_options(imap: &ImapServer, token_url: &str) -> Options {
    [
        ("host", "127.0.0.1".to_string()),
        ("port", imap.port.to_string()),
        ("tls", "none".into()),
        ("user", USER.into()),
        ("refresh_token", "rt-0".into()),
        ("client_id", "test-client".into()),
        ("token_url", token_url.into()),
        ("provider", "outlook".into()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

const KEY: &str = "6f9b1c2e-0000-4000-8000-0000000000a1";

#[tokio::test(flavor = "multi_thread")]
async fn signs_in_with_xoauth2_and_round_trips() {
    let c = connectors("roundtrip");
    let manifest = c.manifest("imap").unwrap();
    let outlook = manifest.providers.iter().find(|p| p.name == "outlook").expect("the outlook provider");
    assert!(outlook.options.iter().any(|(k, v)| k == "host" && v == "outlook.office365.com"));
    assert!(matches!(manifest.auth_for(Some("outlook")), mistarcs_plugin_host::Auth::OauthDevice { .. }));
    assert!(matches!(manifest.auth_for(None), mistarcs_plugin_host::Auth::Fields), "without a provider: a password");

    // a server without SASL-IR: the initial response follows the "+"
    let imap = imap_server(false);
    imap.accepted.lock().unwrap().insert("at-1".into());
    let tokens = token_server();
    let node = c.build("imap", &oauth_options(&imap, &tokens.url), &ProxyConfig::default()).unwrap();

    let data = Bytes::from((0..70_000u32).map(|i| (i % 253) as u8).collect::<Vec<u8>>());
    let locator = node.put(KEY, data.clone()).await.unwrap();
    assert_eq!(node.get(&locator).await.unwrap(), data);
    assert!(node.exists(&locator).await.unwrap());
    assert_eq!(node.list().await.unwrap(), vec![KEY.to_string()]);
    let o = node.overhead().await;
    assert!((1.36..1.38).contains(&o.ratio) && o.per_object > 0, "a fragment takes about a third more as a mail: {o:?}");
    let q = node.quota().await.unwrap().expect("the server offers QUOTA");
    assert_eq!((q.total, q.used_bytes()), (Some(1 << 30), Some(3 << 20)));
    node.delete(&locator).await.unwrap();
    assert!(!node.exists(&locator).await.unwrap());

    assert_eq!(tokens.calls.load(Ordering::SeqCst), 1, "one renewal, then the token is reused");
    assert_eq!(imap.logins.load(Ordering::SeqCst), 0, "no password login");
    assert_eq!(*imap.offered.lock().unwrap(), vec!["at-1".to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_token_is_renewed_once() {
    let c = connectors("renew");
    let imap = imap_server(true);
    imap.accepted.lock().unwrap().insert("at-1".into());
    let tokens = token_server();
    let node = c.build("imap", &oauth_options(&imap, &tokens.url), &ProxyConfig::default()).unwrap();
    let locator = node.put(KEY, Bytes::from_static(b"first")).await.unwrap();

    // the service revokes the token and drops the open session
    {
        let mut acc = imap.accepted.lock().unwrap();
        acc.clear();
        acc.insert("at-2".into());
    }
    imap.revoke.store(true, Ordering::SeqCst);
    assert_eq!(&node.get(&locator).await.unwrap()[..], b"first");
    // the second renewal had to use the rotated refresh token (rt-1)
    assert_eq!(tokens.calls.load(Ordering::SeqCst), 2);
    assert_eq!(*imap.offered.lock().unwrap(), vec!["at-1".to_string(), "at-1".into(), "at-2".into()]);

    // a token the server never takes: a clear error, no endless renewing
    imap.accepted.lock().unwrap().clear();
    let fresh = c.build("imap", &oauth_options(&imap, &tokens.url), &ProxyConfig::default()).unwrap();
    let err = format!("{:#}", fresh.get(&locator).await.unwrap_err());
    assert!(err.contains("token renewal failed") && err.contains("invalid_grant"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_refuses_every_token_gives_a_clear_error() {
    let c = connectors("refuse");
    let imap = imap_server(true);
    let tokens = token_server();
    let node = c.build("imap", &oauth_options(&imap, &tokens.url), &ProxyConfig::default()).unwrap();
    let err = format!("{:#}", node.put(KEY, Bytes::from_static(b"x")).await.unwrap_err());
    assert!(err.contains("OAuth refused") && err.contains("IMAP enabled"), "{err}");
    assert!(!err.contains("at-1"), "no token in errors: {err}");
    assert_eq!(tokens.calls.load(Ordering::SeqCst), 1, "a token refused right after its renewal is not renewed again");
}
