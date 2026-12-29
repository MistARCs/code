# Connector test lab (WSL / Ubuntu 24.04)

Validates the connectors against **real** storage software on localhost, with no
external accounts. Self-hosted servers cover five connectors (S3 and WebDAV each
over HTTP and HTTPS); the cloud connectors (OneDrive, Google Drive, Dropbox,
Telegram) are tested separately with throwaway accounts.

## Servers

| node | server | address | credentials (throwaway) |
|------|--------|---------|-------------------------|
| s3     | rclone serve s3     | http://127.0.0.1:9000  | MISTARCSKEY / MISTARCSSECRET0123, bucket `mistarcs` |
| s3tls  | rclone serve s3     | https://localhost:9443 | same |
| webdav | rclone serve webdav | http://127.0.0.1:8080  | dav / davpass |
| davtls | rclone serve webdav | https://localhost:8443 | dav / davpass |
| ftp    | vsftpd              | 127.0.0.1:21           | ftpuser / ftppass |
| sftp   | OpenSSH             | 127.0.0.1:2222         | sftpuser / sftppass (host key in `/opt/lab/lab.env`) |
| imap   | Dovecot (IMAPS)     | localhost:993 (STARTTLS and plain: 143) | mailuser / mailpass |
| smb    | Samba 4.19 (SMB3 only, signing mandatory, encryption offered) | 127.0.0.1:1445, shares `mistarcs` and `secure` (encryption required) | smbuser / smbpass |
| bad    | rclone serve s3     | https://localhost:9444 | cert from an **untrusted** CA — must be refused |
| ftps   | vsftpd (explicit TLS) | ftps://localhost:21 | ftpuser / ftppass (FTP plugin test) |
| osftp  | OpenSSH via Tor onion service | `<onion>.onion:22` | as sftp (Tails test only) |
| os3    | S3 via a logging `socat` as onion service | `http://<onion>.onion` | as s3 (Tails test only) |

TLS uses a throwaway **lab CA** (installed into the system trust store) that
signs a proper server certificate (`CA:FALSE`, SAN `localhost` / `127.0.0.1`).

## Run

```bash
sudo bash setup.sh                 # installs + starts the servers
sudo bash start.sh                 # after a WSL restart: starts them again (nothing installed)
bash test.sh /path/to/mistarcs     # node tests, negative TLS test, full cycle
```

WSL stops an idle distribution; the services do not come back by themselves
(rclone runs without a unit, the SSH socket unit is replaced by the service).
`start.sh` brings them back.

SSH on port 2222 is key-only; the only password login is the throwaway
`sftpuser`, restricted to SFTP (no shell, no port forwarding), because the sftp
server is also published as an onion service. To get admin access as root, pass
your public key: `sudo LAB_ADMIN_PUBKEY="$(cat ~/.ssh/id_ed25519.pub)" bash setup.sh`.
Switch the onion services off when not testing: remove the `HiddenService*`
lines from `/etc/tor/torrc` and `systemctl restart tor@default`.

The scripts may have Windows line endings in a Windows checkout; strip them
first: `sed 's/\r$//' setup.sh > /tmp/setup.sh`.

Static Linux build used for the test:

```bash
cd /mnt/c/Users/Chris/MistARCs/Client
CARGO_TARGET_DIR=$HOME/mistarcs-target CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
cargo build --release -p mistarcs --target x86_64-unknown-linux-musl
```

## Result (2026-12-22, static musl binary, TLS via rustls + ring)

- **All seven nodes pass `node test`** (write/read/delete): s3 and webdav over
  HTTP and HTTPS, ftp, sftp, and imap over TLS.
- **Negative test:** the endpoint with a well-formed certificate from an
  untrusted CA is refused with `invalid peer certificate: UnknownIssuer`.
- **Full cycle over the TLS paths** (s3tls, davtls, ftp, sftp, imap; k=2 of 5):
  distribute → deep health `5/5` → wipe both HTTPS nodes → `DEGRADED 3/5` →
  `repair --deep` (10 fragments recreated) → `5/5` → restore **byte-identical**.
- **Read-repair over TLS:** after wiping s3tls, `get --repair` healed 5 fragments,
  restore byte-identical; a following `scan --deep --repair` found nothing left.

Earlier run (2026-12-21, native-tls build): all five connectors passed, full
cycle identical, `move-fragments` worked.

## SOCKS proxy coverage (2026-12-22)

`socks-test.sh` runs the connectors through `socks-logger.py`, a minimal SOCKS5
server that logs every connection (SOCKS username, address type, target), so
the proxy itself shows what went through it:

```bash
bash socks-test.sh /root/mistarcs-target/x86_64-unknown-linux-musl/release/mistarcs
```

Result (static musl binary):

- Startup warning lists only `ftp`; s3, s3tls, davtls, sftp and imap pass
  `node test` through the proxy.
- The proxy saw one connection per node with **five distinct isolation tags**;
  `localhost` targets arrived as names (`atyp=domain`), so no local DNS lookup.
  FTP did not appear (it connects directly, as warned).
- Full cycle through the proxy (s3tls, davtls, sftp, imap; k=2 of 4): restore
  byte-identical.
- **Proxy down:** every routed node fails, none falls back to a direct
  connection; FTP still works directly.
- Stream isolation off: no SOCKS credentials are sent.
- With **real Tor** (`[proxy] tor = true`): an S3 node reached a public HTTPS
  server through Tor; with Tor stopped it was refused (`SOCKS error`).

## No built-in connectors any more (2026-12-22)

The program contains no storage connectors; every kind is a plugin. Without
plugins it stores nothing and says which plugin to install. The static binary
shrank from 34 MB to 17.9 MB (OpenDAL, async-imap and the SSH libraries left
the program).

All plugin tests above ran again against the new binaries, for both loaders.
`plugin-mail-chat-test.sh` and `plugin-sftp-test.sh` take `OLD=<binary from
before the plugins>`: the old binary writes with its built-in connectors, the
new one reads only through plugins, which is exactly what an upgrade does.
Without `OLD` that check is skipped.

## Shell (2026-12-28, Windows)

`mistarcs shell` with commands piped in: 5 × `ls` in one session 0.12 s
against 0.48 s as single commands (vault unlocked and plugins loaded once);
a wrong command prints clap's message and the session goes on; `lock`
forgets the secrets.

## Plugin start time (2026-12-28, Windows, release build)

Every start compiled all 13 WASM plugins: `plugins list` about 2.8 s (the
SFTP plugin alone about 2 s). With the manifests embedded
(`mistarcs plugins embed`): `plugins list` about 50 ms, `node test` on a
local node about 140 ms (only that plugin compiled). An embedded manifest
changed by hand is refused on first use.

## TPM unlock aid on Linux (2026-12-27, swtpm)

The WSL kernel has no vTPM proxy, so `tpm-unlock-test.sh` runs swtpm in
socket mode and points the plugin at it (`MISTARCS_TPM_DEVICE=tcp:…`; the
same TPM 2.0 command bytes as on `/dev/tpmrm0`): seal the codeword (200-byte
file, no codeword in it), open without the codeword (also with a wrong one in
the environment), reseal on `db factor`, a fresh simulator (another TPM)
refuses to load the object (0x1df) and MistARCs asks, likewise without the
sealed file and without any TPM device; `db unlock off` cleans up.

## TPM unlock aid (2026-12-27, Windows, Intel PTT TPM 2.0)

In a throwaway home with a codeword and four local nodes, plugin
`factor_tpm.dll`: `db unlock tpm` sealed the codeword (256-byte RSA blob, no
codeword in it); `db status` found the database without the codeword, also
with a wrong one in the environment; `db factor codeword` resealed the new
one; with the sealed file moved away it fell back to asking; `db unlock off`
deleted key and file. The Linux build compiles the plugin (it says "Windows
only").

## Database factor and manifest export (2026-12-27)

`db-factor-test.sh` (local nodes, both loaders), the YubiKey replaced by its
backup secret (the same answer, no device; the Linux build has no device
access yet, which the test also shows):

- `db push` with a codeword; `export` of one file, a prefix and everything
  with its own password (paths mirrored); restore of a file from its manifest
  alone with the catalog moved away; `--remote export --all` gives the same
  manifests.
- `db factor yubikey`: same generation found with the YubiKey factor, old
  version gone (fragment count unchanged), `--remote ls` works; a wrong
  secret finds nothing; a remote-mode `put` moves it on (generation 2).
- `db factor codeword` back with a new codeword, then codeword -> codeword:
  the old codewords find nothing; in the end exactly one database version.
- A switch with the wrong current factor changes neither config nor nodes.

On Windows with a real YubiKey 5 (firmware 5.4.3), in a throwaway home with
four local nodes:

- An OTP slot with touch is refused by the key at once over CCID (status
  6985 after 0 ms); hence the OATH entry with touch as the default, the OTP
  slot only without touch.
- `db yubikey setup` (OATH) and `test` with the backup secret: match.
- codeword -> YubiKey with a touch, `db status` and a `--remote get` (file
  identical) with password + touch only, back to a new codeword with a touch;
  exactly one database version left.
- Yubico Authenticator, while open, holds the key exclusively; with it closed
  everything works.
- After the move into the provider plugin `factor_yubikey`: `db factor
  yubikey` and `db status` with a touch, once with the WASM plugin, once with
  the native one; `node add --kind yubikey` refused (not a storage kind).
- The Linux lab runs `db-factor-test.sh` with the plugin computing the
  backup-secret answer (both loaders); without the secret the plugin says
  that this build has no smart card access.

## SMB plugin (2026-12-27)

`plugin-smb-test.sh` against the lab's Samba, configured like the server
(SMB3 only, signing mandatory, encryption offered; share `secure` requires
encryption). `smb-sniff.py` relays a connection and logs which kind of SMB
frames pass. For both loaders:

- `node test` for every mode: default (`off`) signed (AES-CMAC), `auto` and
  `required` encrypted (AES-GCM), the `secure` share encrypted even with the
  default; nested root folders created on first write.
- On the wire: with `auto` the client sends only encrypted frames after the
  sign-in and the share name never shows in the clear; with `off` every
  frame is signed.
- Full cycle (k=3 of 5 with four SMB nodes): identical, identical again with
  two SMB nodes emptied, repair 4 fragments, healthy.
- Remote database written to and found on four SMB nodes (listing).
- Wrong password, unknown user, unknown share refused with clear messages;
  a share path or `..` in the root refused.
- `account add smb`: password only in `secrets.vault`.
- Through the logging SOCKS proxy; refused with the proxy down.
- Plugins built before host API 1.3 still run with the new host (account
  test with the earlier `.so` files).

Samba only sends its cipher choice to a client that sets the (formally SMB
3.0) encryption capability; the plugin sets it, as Windows does.

## Account assistant (2026-12-27)

`plugin-account-test.sh` answers the assistant's questions on stdin and plays
the browser (`plugin-oauth-test.sh` covers `mistarcs oauth`, now with Google's
device code and `--browser`). For both loaders:

- gdrive (client ID and secret asked, device code), onedrive (public client,
  device code, stored as videos), dropbox (pasted code), imap with STARTTLS
  and unencrypted on port 143 (name asked): all saved and tested.
- `config.toml` holds only `vault:` references; no token, secret or password
  in it or in any output; `secrets.vault` encrypted (600); no `secrets.env`.
- Wrong IMAP password: the test fails, nothing saved. Wrong master password:
  stops before the first question. Existing name and missing plugin refused.
- `account list`, `node test` for all five, `reauth` (device code again),
  `remove` (node and its secrets gone), lost `secrets.vault` gives a clear
  message for that node only.
- IMAP without `tls` still uses TLS on 993.

The lab's Dovecot once answered "Internal login failure (process_limit
reached?)" while WSL's clock jumped; a repeat run passed.

## OneDrive, Google Drive and Dropbox as plugins (2026-12-22)

`plugin-cloud-test.sh` runs the three plugins against local stand-ins for the
APIs (`onedrive-mock.py`, `gdrive-mock.py`, `dropbox-mock.py`: short-lived
tokens so the refresh runs, paged listings, OneDrive downloads answered with a
redirect to a pre-authenticated URL). For both loaders:

- `node test` for all three.
- Full cycle (k=2 of 4): OneDrive and Google Drive data lost, restore
  byte-identical, repair 12 fragments, healthy; then Dropbox lost, restore
  identical again, repair.
- Wrong refresh token refused with a clean message; no secret in any output
  and none in the stand-ins' logs.
- Through the logging SOCKS proxy: one isolation tag per node, restore
  identical; all three refused with the proxy down.

The old built-in connectors (OpenDAL) have the real API addresses compiled
in, so they cannot be pointed at the stand-ins: compatibility with data they
wrote in a real cloud rests on following OpenDAL's source (paths, folder
handling, upload thresholds), not on a test here.

## SFTP as a plugin (2026-12-22)

`plugin-sftp-test.sh` runs the SFTP plugin (russh inside the plugin, TCP from
the host; as WASM built for `wasm32-wasip1`) against the lab's OpenSSH:

```bash
bash plugin-sftp-test.sh <static binary> <dir with storage_sftp.wasm + storage_local.wasm> wasm
bash plugin-sftp-test.sh <glibc binary>  <dir with .so>   so
```

Result for both loaders:

- Password login and login with an **encrypted ed25519 key** (the host reads
  `key_file` and hands the plugin the contents).
- **Compatible:** a file written by the built-in connector is restored
  byte-identical by the plugin, health 3/3.
- Full cycle (k=2 of 3) with one node's data lost: restore identical, repair,
  healthy.
- Wrong host key refused ("Unknown server key"), wrong password refused, no
  key material in any output.
- Through the logging SOCKS proxy: one isolation tag per node, restore
  identical; refused with the proxy down.
- Throughput, 40 MB, k=2 of 3 (WSL, loopback): native plugin as fast as the
  built-in (put 1.6 s, get 3.4 s); WASM about three times slower when writing
  (put 3.1 s, get 2.9 s; the built-in in that run 1.0 / 0.8 s): the SSH
  cipher runs in the sandbox without hardware acceleration. Over Tor the
  network is the limit long before that.

Found on the way: with tokio's default `event_interval` (61), the waiting
operation was only looked at every 61 polls of the reading task, each of
which may wait for data: 16 s for `node test`. With `event_interval(1)`:
0.2-0.3 s (built-in: 0.17 s).

## IMAP and Telegram as plugins (2026-12-22)

`plugin-mail-chat-test.sh` runs the IMAP plugin (its own small IMAP client over
the host's TLS) against Dovecot and the Telegram plugin (Bot API over the
host's HTTP) against `telegram-mock.py`, a local stand-in for the Bot API
(sendDocument, getFile, download, deleteMessage; it logs requests without the
token). Again for both loaders:

```bash
bash plugin-mail-chat-test.sh <static binary> <dir with .wasm> wasm
bash plugin-mail-chat-test.sh <glibc binary>  <dir with .so>   so
```

Result, identical for WASM and native:

- **Compatible:** a file written by the built-in connectors (bare binary, same
  home) is restored byte-identical by the plugins, health 3/3. The built-in
  IMAP connector quoted the folder name twice, so its data lies in a folder
  named `"MistARCs"` (quotes included); the plugin uses that folder if it
  exists. Found by this test.
- Full cycle (k=2 of 3) with the Telegram data lost: restore byte-identical,
  repair 3 fragments, healthy.
- Wrong IMAP password: "IMAP login failed". Unreachable Bot API: refused.
  The bot token appears in no output (the host shows only scheme and host of a
  URL in errors) and in no request body.
- **Through the logging SOCKS proxy:** one isolation tag per node, IMAP by
  name (resolved by the proxy), restore byte-identical; both refused with the
  proxy down.

## S3, WebDAV and local as plugins (2026-12-22)

`plugin-http-test.sh` runs the S3, WebDAV and local plugins (HTTP through the
host, host API 1.1) for **both loaders**: the static binary with `.wasm`
plugins built on Windows (the Tails case), and a glibc build with native `.so`.

```bash
bash plugin-http-test.sh <static binary> <dir with .wasm> wasm
bash plugin-http-test.sh <glibc binary>  <dir with .so>   so
```

Result, identical for WASM and native:

- The plugins replace the built-in `s3`, `webdav` and `local`; `node test`
  passes for S3 and WebDAV over HTTP and HTTPS, and for local.
- The endpoint with a certificate from an untrusted CA is refused with
  `invalid peer certificate: UnknownIssuer`: plugin HTTP uses the host's TLS
  configuration, the same as every other connection.
- Full cycle (k=2 of 4) with both HTTPS nodes wiped: restore byte-identical,
  `repair --deep` recreated 6 fragments, healthy.
- **Through the logging SOCKS proxy:** one isolation tag per node, names
  resolved by the proxy, restore byte-identical; refused with the proxy down.

The S3 signature (SigV4) is also checked against the "GET Object" example of the
AWS documentation (unit test), and rclone's S3 server verifies every request.

Note for running the lab from Git Bash on Windows: set `MSYS_NO_PATHCONV=1`,
otherwise paths like `/tmp/lab/…` inside the ssh command get rewritten.

## WASM plugins: the Tails case (2026-12-22)

`plugin-wasm-test.sh` runs the **static musl binary** (no native loader) with the
local (folder) and FTP plugins as **WASM**, built on Windows and copied over unchanged,
installed as official plugins. A native `.so` of the FTP plugin lies next to
them on purpose.

```bash
# on any machine: cargo build --release -p mistarcs-plugin-local -p mistarcs-plugin-ftp --target wasm32-unknown-unknown
bash plugin-wasm-test.sh <static binary> <dir with the .wasm files>
```

Result:

- The binary stays statically linked (34 MB with the WASM runtime, was 23 MB).
  The native `.so` is listed as disabled ("this static build has no native
  plugin loader; use the .wasm plugin"); the `.wasm` plugins are active, the FTP
  one replacing the built-in.
- `node test` from inside the sandbox: folder, FTP and FTPS.
- Full cycle over two folder nodes, FTP and FTPS (k=2 of 4): a folder node and
  the FTP node wiped, restore byte-identical, `repair --deep` recreated 6
  fragments, healthy.
- **FTP from the sandbox through the logging SOCKS proxy:** control and data
  connections with one isolation tag per node, restore byte-identical; with the
  proxy down FTP is refused.

## FTP plugin (2026-12-22)

`plugin-ftp-test.sh` tests `plugins/storage-ftp` against vsftpd, installed as
an official plugin next to a glibc build (static musl builds cannot load
plugins). vsftpd now also offers explicit FTPS with the lab certificate.

```bash
CARGO_TARGET_DIR=$HOME/mistarcs-gnu cargo build -p mistarcs -p mistarcs-plugin-ftp
bash plugin-ftp-test.sh $HOME/mistarcs-gnu/debug
```

Result:

- The plugin replaces the built-in `ftp`; `node test` passes for plain FTP
  and FTPS (`ftps://`, `AUTH TLS` + `PROT P`, the host does TLS).
- Full cycle over plain FTP, FTPS and S3/TLS (k=2 of 3): plain FTP node wiped,
  restore byte-identical, `repair --deep` recreated 3 fragments, healthy.
- **Through the logging SOCKS proxy:** control (`:21`) and passive data
  connections of both FTP nodes went through it, each node with its own
  isolation tag, names resolved by the proxy; restore byte-identical. With the
  proxy down the FTP node is refused — FTP no longer bypasses the proxy.

Finding: closing a connection must be a **lingering close** (send our end, then
read until the peer closes). Releasing the socket at once answers the server's
last packets with a reset, which makes the server drop data it has not read
yet: vsftpd answered `426 Failure reading network stream` and kept truncated
FTPS uploads (cut at 16 KiB TLS records). The host now closes this way for
every plugin connection.

## Tails (2026-12-22, Tails 7.19.1 in QEMU/KVM inside WSL)

Image verified before use: OpenPGP signature by the Tails signing key
(`A490 D0F4 D311 A415 3E2B B7CA DBB8 02B2 58AC D84F`) and SHA-256 against the
official list. The lab SFTP server is published as a Tor **onion service**
(`/var/lib/tor/mistarcs-sftp`); `make-tails-disk.sh` puts the static binary and
`tails-test.sh` (onion address and host key filled in) on a small FAT disk that
is attached to the VM as a USB stick.

```bash
# in WSL, as root, from this directory
bash make-tails-disk.sh /root/mistarcs-target/x86_64-unknown-linux-musl/release/mistarcs
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 4096 \
  -cdrom /opt/tails-dl/tails-amd64-7.19.1.iso -boot d -usb -device qemu-xhci,id=xhci \
  -drive if=none,id=stick,file=/opt/tails-vm/mistarcs-disk.img,format=raw \
  -device usb-storage,bus=xhci.0,drive=stick,removable=on -device usb-tablet \
  -nic user,model=virtio-net-pci -vga std -display gtk
# in Tails: connect to Tor, open the MISTARCS disk in Files, then in a terminal:
#   bash /media/amnesia/MISTARCS/tails-test.sh
```

Result:

- The **static binary runs** in Tails with no dependencies.
- **Local cycle** (4 folder nodes, k=2, two wiped): restore byte-identical.
- **SFTP over Tor to the onion service** through Tails' Tor (`127.0.0.1:9050`,
  `[proxy] tor = true`): `node test` ok in 4.9 s (the very first connection from
  WSL, right after publishing the descriptor, took ~110 s).
- **Data over Tor:** a file spread over two local nodes and the onion node,
  restored after wiping one local node (so the onion fragment was needed):
  byte-identical, ~200–370 KiB/s over the onion.
- **Proof that OpenDAL traffic goes through Tor in Tails:** an S3 node (OpenDAL,
  not using our proxy) pointed at the lab S3 server published **only** as an
  onion service: `node test` ok (6.7 s). On the server side a logging `socat` in
  front of S3 recorded exactly one connection, 3 s after the test's marker, from
  `127.0.0.1` — the local Tor daemon, which is how every onion connection
  arrives. Tails' resolver mapped the `.onion` to an internal IPv6 address
  (`fe8c:…`), i.e. Tails resolves and routes transparently through Tor.

## Findings (Tails)

- **Tails routes, it does not block.** The original test 5 expected a clearnet
  connector to be blocked. Instead the S3 node (OpenDAL, which does not use our
  SOCKS proxy) reached its server. `env` shows no proxy variables, a plain
  `curl` reports `"IsTor": true`, and our binary is static (so no
  `torsocks`/`LD_PRELOAD`). The conclusive proof is test 6 (onion-only server,
  checked on the server side, see above): Tails sends the user's outgoing
  traffic through Tor at network level. So there was **no clearnet leak**, but
  those nodes ran over Tails' routing, **not our proxy and without our per-node
  stream isolation**. Earlier docs claiming "OpenDAL connectors don't work in
  Tails" were wrong. Test 5 now reports the route instead of expecting a block.
  (The Cloudflare edge that answered changed between runs, Copenhagen then
  Frankfurt — it follows the Tor exit and proves nothing by itself.)
- **Onion services in the lab are for the test only.** They were switched off
  right after the run (torrc lines removed, keys deleted, so the addresses can
  never come back).
- Outside Tails the OpenDAL connectors still go direct. Planned fix: give OpenDAL
  an HTTP client that uses our SOCKS proxy explicitly, so every connector is
  routed and isolated by us, everywhere.
- The startup warning listed `local` folder nodes as "connecting directly";
  fixed, it now lists only network kinds that bypass the proxy.
- QEMU started this way has no clipboard sharing with the guest; for easier
  testing use virt-manager with SPICE.

## Findings

- **rustls is stricter than OpenSSL about certificates.** The first lab used a
  self-signed certificate (`CA:TRUE`) directly as the IMAP server cert; OpenSSL
  accepted that, rustls refuses it (`CaUsedAsEndEntity`), as browsers do. The lab
  now uses a CA plus a proper server certificate. Real providers are not
  affected; self-hosted servers with such a cert would need a proper one.
- **Trust store:** the static binary reads the system root store
  (`/etc/ssl/certs`), so a private CA installed with `update-ca-certificates` is
  trusted. A future client option for an explicit CA file or a pinned
  certificate would help where the system store can't be changed (e.g. Tails).
- **Shallow vs. deep health:** rclone's s3/webdav servers cache directory
  listings (~5 min), so after deleting fragment files on disk the shallow
  `health` still reported them present, while `get` and `health --deep` correctly
  saw them gone. A caching layer (or a provider that misreports) can fool
  existence checks — the periodic **deep scan** is the source of truth.
- **FTP root:** vsftpd without chroot lands in the user's home, so the node's
  `root` must point there (e.g. `/home/ftpuser/mistarcs`), not `/mistarcs`.
- **Dovecot** rejects one-line blocks like `inet_listener imap { port = 0 }`
  ("Garbage after '{'"); blocks must be multi-line.
- Ubuntu 24.04 serves ssh via socket activation, which ignores `Port` in
  sshd_config; the lab disables `ssh.socket` and runs `ssh.service` on 2222.
