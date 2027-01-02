# MistARCs architecture: core, plugins, transport

Status: steps 1-4 of the migration are done: every storage connector is a
plugin, the program contains none (see "Migration").

## Goals

- The **core is pure logic.** It knows no storage service, no network and no
  provider-specific format.
- **Everything provider-specific is a plugin**: a separate file next to the
  binary. Users install only the plugins they actually use (installation
  hygiene) and can write and add their own.
- Where the threat model requires it (Tails, privacy mode), the guarantee
  "**no connection bypasses Tor**" is enforced technically by the host — not
  promised by each plugin.

## Layers

```
mistarcs (host binary)
├── frontend     cli (later: gui, mobile apps)
├── core         encryption, erasure coding, placement, catalog / manifests,
│                scan / repair, download scheduler — no I/O of its own
├── plugin host  native loader (.dll / .so / .dylib)   wasm loader (.wasm)
└── transport    direct | socks5 | tor — the ONLY code with network access:
                 remote DNS, per-node stream isolation, TLS, no fallback

plugins/
├── storage-ftp.wasm     storage-sftp.so     storage-s3.dll   ...
└── transform-zstd.wasm  transform-disguise.wasm              ...
```

The core talks to storage only through the `Backend` interface
(`put / get / exists / delete / list` + capabilities) and to transformers only
through a `Transformer` interface. Both loaders produce exactly these
interfaces; the core cannot tell a native plugin from a WASM plugin.

## Two loaders, by file format

Which loader is available depends on the edition and the mode:

| edition / mode | native loader | wasm loader | why |
|---|---|---|---|
| **Tails / Max Security** build | not built in | yes | the static binary cannot load native libraries; Tor must be enforced |
| **privacy mode** (any OS) | official plugins; own plugins only after activation, with a note that they could connect around Tor | yes (preferred) | official plugins count like built-in code; Tor is only *guaranteed* for WASM |
| **standard / team** (desktop, server) | yes | yes | speed; own and trusted plugins |
| **enterprise** | per policy, e.g. `[plugins] native = false` | yes | the administrator decides |
| **mobile** (Android, iOS) | no | yes (interpreter on iOS) | platform rules forbid loading foreign native code |

The Tails build simply does not contain the native loader: it is absent, not
just switched off.

### Trade-offs (why both)

| | native (.dll/.so) | WASM |
|---|---|---|
| speed | full native speed | ~1.2–2× slower for CPU-heavy work (estimate), 128-bit SIMD only; irrelevant for network-bound connectors |
| one file for all platforms | no — one build per OS × CPU (glibc and musl on Linux) | yes |
| can bypass the host's network / Tor | **yes** (full process rights) | **no** (sandbox) |
| can read process memory (keys) | **yes** | no |
| a crash takes down the tool | yes | no |
| reuse big Rust crates (reqwest, OpenDAL, russh) | yes | only through the host API |
| host size / start-up | small | runtime adds roughly 10 MB; modules are compiled at start (no cache on Tails) |

## Plugin SDK: one source, two build targets

- Plugins are written against **`mistarcs-plugin-sdk`** (Rust first; a C header
  for other languages later).
- **Rule:** a plugin does I/O only through the **host API**: network (TCP,
  TLS, HTTP), files (only the directory granted in its configuration), log,
  clock, randomness. Never its own sockets.
  - WASM: enforced by the sandbox.
  - Native: a convention — native plugins run with full process rights.
- The same source builds as a native library and as a WASM component.
- **Synchronous calls:** each plugin call blocks until it is done; the host
  runs calls on worker threads and controls parallelism (streams per node).
  This avoids async across the plugin boundary (a DLL would otherwise bring its
  own copy of the async runtime) and fits WASI 0.2.
- **Native-library plugins** — built on big crates with their own network
  stack (e.g. OpenDAL, russh) — are allowed in the native world as a fast path.
  They are native-only, and Tor for them is injected, not enforced. The Tails
  edition needs an SDK-pure variant of such a connector.

## Storage connector interface (sketch, API v1)

**Manifest** (embedded in the plugin file):

- `name`, `kind` (e.g. `ftp`), plugin version, plugin API version
- `needs`: subset of `tcp`, `tls`, `http`, `udp`, `fs`
- `class`: `professional` | `consumer` | `experimental` (storage classes)
- options schema: name, type, whether **secret**, whether it **identifies the
  location** (used for node fingerprints), whether it is **advanced** (tuning,
  not asked by the account assistant), default value, help text
- `auth`: how a user signs in: `fields` (ask the options), `oauth_device`
  (device code: endpoints, scope, whether the client needs its secret) or
  `oauth_code` (a code shown by the service and pasted). `mistarcs account
  add` follows it generically; what it collects goes into `secrets.vault`
  (encrypted with a key derived from the master key), and the node options
  refer to it as `vault:<node>/<option>`.

The manifest is also **embedded in a WASM plugin file** (custom section
`mistarcs.manifest`, written at build time by `mistarcs plugins embed`): at
start MistARCs reads only these sections and compiles a plugin when it is
first used (`plugins list` takes about 50 ms instead of about 3 s with all
official plugins). On that first use the manifest the plugin reports must
equal the embedded one, else it is refused. Plugins without the section are
compiled at start as before.

**Plugin functions:**

```
open(options)              -> node | error
capabilities(node)         -> { max_object_size, can_list, streams }
put(node, key, bytes)      -> locator
get(node, locator)         -> bytes
exists(node, locator)      -> bool
delete(node, locator)      -> ()
list(node)                 -> [key]
close(node)
```

**Host API offered to plugins:**

```
tcp_connect(host, port)                 -> stream    (through the transport)
tls_connect(host, port)                 -> stream    (host does TLS: rustls,
                                                      system roots or per-node
                                                      CA file / pinned cert)
stream_read / stream_write / stream_close
http_request(method, url, headers, body) -> response (through the transport)
fs_read / fs_write / fs_list / fs_delete              (granted directory only)
log(level, message), now(), random(bytes)
card_open(reader filter) / card_transmit(apdu) / card_close  (smart cards, 1.4)
```

**Security providers** (`role: factor` in the manifest) are plugins too: the
hardware part of the wandering database's password. They are kept apart
from the storage kinds and reached through one generic plugin function,
`call(op, input)`, with the operations `status`, `check_free`, `enroll`,
`remove`, `respond` (the device's answer to a challenge derived from the
master password), `respond_soft` (the same answer from the backup secret, no
device) and `probe`. The protocol lives in the plugin; the host only passes
APDUs to a smart card (PC/SC), each card held in a transaction from
`card_open` to `card_close` (one small thread per session owns card and
transaction). `factor_yubikey` (OATH entry with touch, or an OTP slot) runs as
WASM: it can reach the card and nothing else, no network. Only the codeword
stays built into the binary.

Security providers carry **tags** in their manifest, as storage plugins
carry their class: `usage` (`factor` or `unlock_aid`), `binding`
(`portable` or `this_computer`) and `privacy` (allowed in privacy mode). The
CLI decides by them, not by name: `db factor` takes only factors, `db unlock`
only unlock aids, privacy mode refuses providers without `privacy` (and
ignores them if configured), other modes show a note that such a provider is
not available in the privacy edition; `plugins list` shows the tags.

`factor_tpm` is an **unlock aid**, not a factor of its own: it seals the
second factor's answer (codeword or YubiKey response) with a TPM key on a
fixed PC (`enroll`), and `respond` unseals it; the database locator is the
same as without it, so other PCs keep working with the factor itself. The
CLI tries it first (`[db] unlock = "tpm"`) and falls back to asking. Native
plugin: on Windows it uses the Microsoft Platform Crypto Provider (NCrypt,
RSA-2048 OAEP/SHA-256); on Linux it speaks TPM 2.0 on `/dev/tpmrm0`
(CreatePrimary of an ECC P-256 storage key, derived from the owner seed on
every call, so nothing stays in the TPM; Create of a sealed data object;
Load + Unseal), with `tcp:host:port` for a simulator. The sealed file goes
through the host's `fs` into `<home>/unlock`.

The host does TLS so that the certificate policy (system trust store, a node's
own CA file or a pinned certificate) is the same for every plugin, and plugins
do not ship their own TLS stack.

## Transformer interface (sketch)

Proof of concept: `crates/transform` (a video with sound that both carry data) with the test tool
`tools/mistarcs-transform`, wired into the node pipeline for now as a host
wrapper (`crates/backends/src/transformed.rs`, node option `transform =
"video"`); later a transformer plugin. The files
are lossless containers in disguise for storage that keeps them unchanged;
uploading them to media platforms that re-encode is out of scope. In the
intended use a transformer belongs to a node: the engine hands the node's
connector an encrypted fragment, and the transformer turns it into the kind of
file that storage expects (a video for a video platform, a photo for an image
host) and back.

Transformers sit at one of two places in the pipeline:

- **before encryption** (e.g. compression): sees plaintext, so it must be
  trusted. Note that compressing before encrypting can reveal content through
  the resulting size.
- **after erasure coding, per fragment** (e.g. disguising a fragment as an
  image or video): sees only ciphertext, may come from an untrusted source.

```
forward(params, bytes) -> bytes
inverse(params, bytes) -> bytes
manifest: position (pre-encryption | per-fragment), size-changing, deterministic
```

Pre-encryption transformers are accepted only from trusted (signed or
explicitly trusted) sources; in privacy mode only signed ones.

## Transport (host)

- `direct` | `socks5` | `tor` (system Tor today; a built-in Tor via the Rust
  implementation *arti* is an option for Windows and Android).
- Per-node stream isolation (SOCKS username = node tag), names resolved by the
  proxy, **no fallback** to a direct connection when the proxy is down.
- The plugin's `needs` are checked at load time: with Tor active, a plugin that
  needs `udp` (e.g. QUIC) is refused.

## Trust and distribution

Kept deliberately simple, so that nobody — least of all a Tails user — spends
time on plugin trust:

- **Official plugins** are installed with MistARCs (one package per plugin from
  the MistARCs apt source; the installer on Windows) into an official plugin
  directory (`plugins` next to the binary, `/usr/lib/mistarcs/plugins`). They
  **load automatically**. Their authenticity comes from the package source:
  apt checks the repository signature.
- **Own plugins** go into the user's plugin folder (`plugins` in the MistARCs
  home, or `[plugins] dir`). The user **activates** one once
  (`mistarcs plugins activate <file>`) and gets a single note: *not an
  official plugin, use it at your own risk, only from a source you trust.*
  After that it loads like an official one. An inactive file is never loaded,
  because loading a native library already runs its code.
- An official plugin wins over an own plugin of the same kind. Plugins of the
  kinds that used to be built in keep their node fingerprints, so nodes and
  manifests from before stay valid.
- Plugin API versioning: the host refuses plugins built for an incompatible
  API version, with a clear message.

For Tails this means: the user enters the storage configuration and the
password and gets to the files — official plugins are simply there.

### Ideas for later (concept, not built)

- **Submission and review:** anyone may submit a plugin. The project checks
  that it really only connects a storage (manifest needs, no other I/O, code
  review) and then adopts it into the official repository and the apt source.
- **One apt package per plugin** (`mistarcs-plugin-<kind>`), so users install
  exactly the connectors they use.
- **Signed plugins / project CA:** an offline Ed25519 root key in the binary
  that signs official plugins or certifies publisher keys; plugins signed by a
  certified publisher load automatically, independent of how they were
  installed. Verification is offline (fits Tails).
- **Pinning activated plugins:** remember the file hash at activation and ask
  again if the file changes.
- **Revocation:** a list of withdrawn plugin versions / minimum versions per
  kind, shipped with updates.
- **Policy:** `policy.toml` may forbid own plugins, or native plugins entirely.
- **WASM** makes own plugins safe by construction (sandbox: no I/O except
  through the host), which removes most of the reason for the note above.

## Migration (the tool keeps working throughout)

1. **SDK crate, plugin API v1, native loader.** The existing built-in
   connectors are registered behind the same registry, so the core sees no
   difference. — **done**: `crates/transport` (the only network code),
   `crates/plugin-sdk` (ABI v1 in `abi.rs`, `StorageConnector`,
   `export_storage_plugin!`), `crates/plugin-host` (native loader, host API,
   `Connectors` registry), `plugins/storage-local` (example), CLI
   `plugins list / activate / deactivate`. Host API v1: log, TCP, TLS, STARTTLS, files in the
   granted directory; `http_request` follows with the first HTTP plugin.
2. **FTP as the first SDK-pure plugin.** It uses the host's TCP, so it goes
   through Tor like everything else — this closes today's only gap. —
   **done**: `plugins/storage-ftp` (FTP and explicit FTPS, kind `ftp`,
   replaces the built-in; options and fingerprint compatible). Verified in the
   lab through a logging SOCKS proxy. The host closes plugin connections with a
   lingering close (see the lab README).
3. **WASM loader.** The same FTP plugin built as `.wasm`, run in Tails. —
   **done**: `crates/plugin-host/src/wasm.rs` (wasmtime; core module, no
   WASI except the small subset described in step 4; interface in `crates/plugin-sdk/src/wasm_abi.rs`). The plugin SDK
   builds the same source as a native library or as `wasm32-unknown-unknown`.
   Both loaders call the same host functions (`HostCtx`), so the rules are
   identical. Per instance: 512 MB memory limit; a trapping instance is
   dropped; a pool of instances serves parallel streams. In privacy mode a WASM
   plugin wins over a native one of the same kind. The static musl binary
   (34 MB with the runtime) runs the `.wasm` plugins — verified with plugins
   built on Windows, FTP through the SOCKS proxy from inside the sandbox.
4. **Port further connectors**; a built-in connector is removed once its
   plugin exists. — **done**: the program contains no connectors any more
   (`crates/backends` keeps options, fingerprints, storage classes,
   jurisdiction detection and the tuning wrapper; OpenDAL, async-imap and
   the SSH libraries left the program). On the way: host API 1.1 adds `http_request` (through
   the transport, with the transport's TLS configuration, no redirects) and
   `now_ms` (WASM has no clock). Done as plugins (native and WASM): `local`,
   `ftp`, `webdav`, `s3` (SigV4 in the plugin), `imap` (own small IMAP
   client over the host's TLS), `telegram` (Bot API over the host's HTTP).
   Options, data layout and node fingerprints match the built-ins, so a
   plugin replaces its built-in without moving data (the IMAP plugin also
   finds the folder the built-in created with quotes in its name).
   `sftp`: russh + russh-sftp (the same libraries as the built-in) inside the
   plugin, each connection on its own small single-threaded runtime, on a TCP
   stream from the host. For that, host API 1.2 adds `read_timeout` (status
   `TIMEOUT`, nothing lost), so async protocol code never blocks forever; the
   WASM build targets `wasm32-wasip1`, and the WASM loader offers a small WASI
   subset: clocks, random numbers, sleeping (`poll_oneoff` on clocks), an
   empty environment, `fd_write` to stdout/stderr (stderr to the debug log),
   `proc_exit`; every other WASI function answers `ENOSYS`, so files and
   sockets stay out of reach. The two SSH crates treat every `wasm32` target
   as a browser; `vendor/` holds them with that condition narrowed to the
   browser target (see `vendor/README.md`). `smb`: an SMB 3.1.1 client of
   its own on a TCP stream from the host (negotiate with SHA-512
   pre-authentication integrity, NTLMv2 in SPNEGO, keys per SP800-108,
   AES-128-CMAC signing; AES-256/128-GCM encryption where the share demands
   it or with `encrypt = auto`/`required`, off by default because the
   fragments arrive encrypted; guest sessions refused); host API 1.3 adds `random` for it
   (the client challenge and session key of NTLM). Options marked `file` (the SSH
   key) are read by the host, which hands the plugin the contents.
   `onedrive`, `gdrive`, `dropbox`: OAuth refresh and the REST APIs over the
   host's HTTP, following OpenDAL's paths, folder handling and upload
   thresholds (OneDrive upload sessions above 4 MiB, Drive resumable uploads
   above 4 MiB, Dropbox single uploads up to 150 MiB), so files the built-in
   connectors wrote are found. Tokens go only to the API hosts, never to
   pre-authenticated upload or download URLs, and never into messages.
5. Signatures, policy rules, plugin packaging per platform.

## Privacy mode: the database on the stick (design, not built yet)

### Why

Today privacy mode keeps no local files: the database (catalog, master key,
settings) lives only on the storages and every command that changes it
writes the whole database again, to a new random place, as `n` fragments
padded to the container size. Measured on 2026-12-30 (local catalog, 7
nodes, default settings): about **1.5 KB per file** plus **1.1 KB per 4 MiB
segment**. Extrapolated:

| content | database |
|---|---|
| 1,000 files, 10 GB | ~4 MB |
| 10,000 files, 100 GB | ~40 MB |
| 100,000 files, 1 TB | ~400 MB |

Over Tor (a few hundred KiB/s per storage) a single `rm` then takes minutes,
and it gets worse as the collection grows. Even an empty database costs
`n x container size` per change (16 MiB with 4 storages). This blocks
privacy mode for real use.

### Decision

In privacy mode the database lives **on a stick** while the user works, and
**in exactly one place at any time**: on the stick or on the storages.

- **Stick file:** one encrypted file holding the nodes (with their secrets),
  the master key, the catalog and the settings. Key and format as the node
  file today (derived from the master password and the second factor,
  `PRIVATE_NODE_FILE_AAD`-style domain separation), so it opens before
  anything else is known. It replaces the node file in privacy mode; a stick
  that holds only nodes (database stored away, see below) is the same file
  without the database part.
- **Working:** the database is held in RAM. After every command that changes
  it, it is written to the stick: write `<file>.new`, flush, keep the
  previous file as `<file>.prev`, rename `.new` into place, read it back.
  Once it reads back correctly, `.prev` is overwritten with random bytes
  (same length, flushed) and deleted, so no older generation stays on the
  stick between two commands. At start a missing or damaged file falls back
  to the newest valid of `.new` / file / `.prev` (only an interrupted write
  leaves those). A crash loses at most the command that was running (data
  fragments are stored before the catalog points to them, as today).
- **No database traffic while working:** uploads carry only data
  containers. The in-use marker and the generation check are not needed per
  command: a stick sits in one device at a time.

### Moving the database: `db store`, `db fetch`, `db status`

- `db store` (stick -> storages): writes the wandering database once, as
  today (random slot, random nodes, padded fragments), however long it
  takes; reads it back to check it; only then removes the database part from
  the stick file. The stick keeps only the nodes.
- `db fetch` (storages -> stick): finds the database with password and second
  factor, writes it to the stick file, checks it, only then deletes its
  fragments on the storages.
- `db status`: where the database is now (stick, storages, both after an
  interrupted move), its generation and size.
- **Interrupted move:** both copies carry the same generation. At the next
  start the tool takes the stick copy, says so, and offers to finish the
  move. A copy with a lower generation is never used for writing.
- At start with no database on the stick the tool looks on the storages and
  offers `db fetch`; it does not work on a database that stays on the
  storages (that would bring back the per-command writes).

### The nodes travel inside the database

The database carries the complete node list with secrets (it is encrypted as
a whole). So a lost or broken stick that held only nodes is no loss: create
the accounts that hold the database again (same names and the same
identifying options: bucket, `root`, folder, endpoint; enough of them to read
`k` fragments), then `db fetch` restores all other nodes and writes a new
stick file. An account whose fingerprint does not match the catalog is named
with what is expected ("account `aws` does not match: expected bucket X, root
Y").

### Stick or storages: the user's choice

- `db new` puts both ways side by side and asks, **without a default**
  (decided 2027-01-01): **stick** keeps the database only on the stick, the
  only copy, a dead man's switch like a hardware wallet; **storages** keeps it
  on the storages between sessions (`db store` when finishing, `db fetch`
  next time), restorable with the accounts, the password and the second
  factor. The choice lies in the stick file's settings (`db.keep`); `db
  status`, `db store` and `db fetch` remind of it. Scripts give `--keep`.
- A second stick (`db copy <path>`) is a further copy either way.
- While the database is stored on the storages, password and second factor
  find it, as today; the switch only holds while it is on the stick.

### Caveats to document

- **Flash memory does not forget reliably.** Removing the database from the
  stick (or overwriting it) may leave encrypted remains in blocks the stick
  moved internally. They are encrypted like the file itself.
- **Shredding by deletion:** a removed file is unreadable once no catalog
  holds its key. The previous generation (`.prev`) would still hold it, so it
  is overwritten with random bytes and deleted right after every successful
  write (see "Working"); "removed" means "key gone" as today. Like every
  overwrite on flash this is best effort: a stick may keep moved blocks, which
  are encrypted.
- **Stick pulled during a session:** writes fail; the tool keeps the database
  in RAM, refuses further changes, and asks for the stick (or `db store`).
- **Tails:** a separate stick, or Tails' encrypted Persistent Storage.

### What stays

- The wandering database code stays: it is the target of `db store` and the
  database of remote mode, which does not change.
- Containers, mixed order, jitter and decoy containers stay as they are.
- A tree-shaped database (small copy-on-write objects per directory and per
  file manifest, so a change costs only what changed) is no longer needed
  for privacy mode; it stays an option to make `db store` cheaper and for
  remote mode.

### Open questions

- File name and flag: reuse `--nodes-file` (the file grows a database part)
  or a new `--stick <file>`?
- Should `db store` remove the database from the stick by default, or ask?
- Migration: a privacy database that exists only on the storages today is
  moved with `db fetch` on first start.
- ~~Container size: 2 MiB instead of 4 MiB~~: decided and done
  (`feat/containers-2mib`): 2 MiB plus 4 KiB for the fragments' headers and
  tags, so the fragments of power-of-two segments fit exactly; a segment the
  engine shrinks to fit a storage is rounded down to a power of two, so its
  file hash still comes from segment pieces. Halves small files and database
  writes in privacy mode. Containers of 4 MiB written before stay readable;
  only those whose live part fits into the new size are filled up.

## Privacy mode: the decoy vault

### Why

Someone forced to give up the password should be able to give a second one
that opens a convincing, harmless database. That only works if nothing in
the decoy betrays the real data: the stick file, the storages and every
command must look the same as without a decoy.

### Design

- **Two slots in every stick file**, also without a decoy. The file is two
  halves of equal size; each half is an encrypted blob (padded to a power of
  two of at least 64 KiB) followed by random bytes. Without a decoy the second
  half is random. Opening tries both halves with the key from password and
  second factor; a stick file of before (one blob) is still read and gets two
  slots on its next write. Nothing in the file says how many databases it
  holds or which half is which.
- **Created with the database:** `db new` asks whether to create a decoy too,
  with its own password and codeword. The decoy is a complete database of
  its own (same accounts and settings, its own master key and files).
- **The real database looks after the decoy**, never the other way round: it
  keeps the decoy's stick key, and after every change it writes the decoy's
  slot again with
  - the same accounts and settings,
  - every container the real database uses (data, decoy containers, the
    deletion queue, a stored database's fragments) recorded as the decoy's
    **reserve**.
- **Reserve containers** are a kind of decoy container that MistARCs never
  removes on its own: not when trimming decoy containers after an upload,
  not in `defrag` (it packs only partly used containers; reserve containers
  count as full), not in `orphans` (they are known), not in `repair` (decoy
  containers are not checked). New files of the decoy come on top of the
  reserve; they replace nothing. The reserve counts in the space a storage
  uses, so the decoy's accounting matches what lies on the storages.
- **One code path:** every command behaves in the decoy exactly as anywhere
  else and says truthfully what it does (`defrag` with nothing to pack says
  "nothing to pack"). There is no simulated work that a comparison of the
  storages before and after could expose.

### What it cannot hide

- Somebody who makes you delete under the decoy password deletes real data
  (as with any account they control).
- Somebody who holds several copies of the stick file over time sees that a
  decoy session changes only one half.
- The decoy should hold plausible content in a plausible amount; the tool
  says so when the decoy is created.

## Local mode: the database mirrored on the storages

Decided 2027-01-01: outside privacy mode, losing the computer must not lose
the data. The accounts, the master password and the second factor are
enough to get everything back.

- **Local copy + mirror.** The home keeps `vault.json`, `catalog.enc`,
  `nodes.vault` and `secrets.vault` for fast work, as before. After every
  change (`persist`) the database (master key + catalog, the format of the
  wandering database) is written to the storages as well. The accounts stay
  local (decided): after a crash they are added again.
- **No second factor per change.** `init` asks for the second factor
  (codeword or YubiKey, the user's choice) and keeps the locator's root in
  `db.key`, sealed with the vault's catalog key: it opens only with the
  master password, like the rest of the home, and adds nothing an attacker
  with the unlocked home would not have anyway. `db.key` also holds the
  generation this computer wrote last; a newer generation on the storages
  (another computer) stops the mirror with a note instead of overwriting it.
- **Four providers.** Files are stored (and the mirror written) only once the
  storages belong to four different providers (decided): one provider alone
  must never be able to lose or hand over a file. Beyond that the choice is
  free. The provider is guessed offline from kind and host
  (`backends::provider`, Gmail and Drive are one provider), `provider=` on a
  node overrides it. Reading always works. `MISTARCS_DEV_FEW_PROVIDERS=1`
  lifts the rule for development and lab tests.
- **A new computer.** `init --restore` creates a provisional vault with the
  password and keeps the locator in `db.key`, marked `restore.pending`:
  nothing can be uploaded, pushed or mirrored then, so the provisional vault
  never overwrites the database. The user adds the accounts; `db pull`
  restores vault and catalog and moves the accounts from the provisional
  vault's keys to the real ones.
- **Database nodes:** `[db] nodes` if set, else every node that can list its
  objects. `[db] mirror = false` switches the mirror off; then `vault.json`
  is the only way back, as before.
- **Cost:** every change writes the database once more (a few fragments and
  the deletion of the previous version). A failed write does not fail the
  command: the change is saved locally, the next change writes again.

## Plaintext only in locked worker arenas

### Why

Keys, password, locator and the decrypted database are locked in RAM, and
privacy mode locks the whole process where the limit for locked memory
allows it. On an ordinary computer with disk swap and the usual limit of
8 MB per process, file data passing through `put` and `get` can still reach
swap. The limit counts per process, so several processes can each lock their
own 8 MB.

### Process model

- **Main process (coordinator):** catalog, keys, placement, network and
  plugins, erasure coding, everything as today, but it never holds plaintext
  of files.
- **Workers:** the same program started again in a hidden mode
  (`mistarcs worker`), connected by pipes. Each locks a fixed **arena** (about
  6 MiB, within the usual 8 MB), turns core dumps and inspection off, loads no
  plugins and opens no network connection. Secrets reach a worker only
  through its pipe, never through the command line or the environment; it
  overwrites its arena after every job.
- **How many:** available cores (`available_parallelism`) minus one, at least
  2, at most 4 by default, in every mode (`defaults.workers`, also in the
  stick settings; `0` = none). With 4 to 8
  cores that is 3 or 4 workers and 18 to 28 MiB of locked plaintext space.
  Designed for real computers, not for small VMs.

### Jobs

| job | in the worker | back to the main process |
|---|---|---|
| plan | read a part of the file (a run of segments) into the arena, hash every segment | per segment its hash and its piece of the file hash |
| encrypt | read the piece, check its hash, encrypt it in the arena, erasure code the ciphertext | the fragments (ciphertext only) |
| decrypt | take the fragments, decode, decrypt in the arena, write the plaintext to the output file at its offset, hash it | the segment's piece of the file hash |

- **The file hash from pieces:** BLAKE3 is a tree hash. When every segment
  but the last has the same size, a power of two of at least 1 KiB (the
  default 4 MiB is), each segment's subtree hash ("chaining value") can be
  computed alone and the pieces merged into the hash of the whole file
  (`blake3::hazmat`). So the plan is read in parts by all workers side by
  side, and a download needs no second pass over the restored file; other
  segment sizes fall back to one worker reading it all.

- Pieces are written at their offset (positional writes), so downloads no
  longer keep finished segments in memory to write them in order.
- **Piece size:** a segment must fit into one arena, so segments are capped
  at the arena size (6 MiB); the default of 4 MiB fits as it is. Only the
  plaintext lies in the arena: it is encrypted where it lies, and ciphertext
  and fragments go to ordinary memory.
- Ciphertext and fragments may live anywhere (swap included): they are worth
  nothing without the keys.

### Protocol

Length-prefixed binary messages over the worker's stdin/stdout, a version
handshake first (worker and main process are the same binary, but a stale
worker must be refused). One job at a time per worker; a job waits for a
free worker, so as many jobs are in flight as there are workers.

- **Shared memory for fragments:** the main process gives every worker a
  shared memory region (32 MiB, a random name; on Unix the name is removed
  once the worker has it). The fragments of a segment, ciphertext only, go
  through it instead of the pipe; the pipe carries the job and its lengths
  and says when a side may read. A job that does not fit, or a worker that
  cannot map the region, uses the pipe as before.
- **Side by side:** a download decodes several segments at once (it used to
  wait for each decode before it took the next fragments), and an upload
  starts the next segments in the workers while the storages take the
  current one.
- A hash job over a whole file remains for segment sizes whose pieces cannot
  be merged. Workers start
with an empty environment, so passwords given to scripts through variables
do not reach them. Code: `crates/core/src/plain.rs` (the interface and the
work on a given buffer), `WIndows/cli/src/worker.rs` (protocol, worker,
pool).

### Failures

- A worker that dies or answers wrongly is restarted and its job repeated;
  repeated failure ends the transfer like a storage error today.
- Without workers (none could be started, or the arena cannot be locked)
  MistARCs says so once and works in the main process as today (decided:
  carry on with a note rather than refuse).

### Every mode

On by default in every mode (decided 2027-01-01; first only in privacy mode).
Since `perf/worker-transfer` the workers cost next to no speed (see
"Measured"); `defaults.workers = 0` switches them off. A server edition (Team,
Enterprise) may want more than 4 workers on many cores, or its own default:
decided when those editions are built.

### Tests

- protocol: every message round trips; a worker of another version is refused
- `put` / `get` byte-identical with 1, 2 and 4 workers, with a worker killed in
  the middle of a transfer, and with workers unavailable
- the main process reads no file data: the read and write paths of files go
  only through the worker interface
- speed with and without workers on a 4 to 8 core computer, over a fast local
  storage and over Tor

### Measured

On a 28-core machine against storage in RAM (256 MiB, k=3 of 5, release
build): in the main process 635 MiB/s up and 357 MiB/s down; with 3 or 4
workers about 420 MiB/s up and 240 MiB/s down (pipes and the extra checksum
pass over the restored file). Far above Tor and most connections, where the
network sets the pace. Still to measure: a 4 to 8 core computer, and Tor.

More than 4 workers bring nothing (measured 2027-01-01, same machine):

| workers | RAM storage, 256 MiB: up / down | CLI, 2 GiB on NVMe, 5 storages, k=3: up / down |
|---|---|---|
| 0 | 638 / 347 MiB/s | 459 / 325 MiB/s |
| 2 | 259 / 244 MiB/s | |
| 4 | 433 / 243 MiB/s | 317 / 218 MiB/s |
| 6 | 435 / 238 MiB/s | |
| 8 | 441 / 241 MiB/s | 310 / 208 MiB/s |
| 12 | 429 / 237 MiB/s | |

(CLI times include the start: unlocking and loading the plugins.) The limit
was the main process, not the workers and not the disk.

**After `perf/worker-transfer`** (2027-01-01, same machine, release build; the
measurement test now runs every count twice with the same workers and counts
the second run, and uses the default segment size of 4 MiB). Four causes were
found and removed: a download decoded one segment at a time, the plan was read
by one worker alone, the fragments were copied through the pipes several
times, and a restored file was read again for its checksum.

| workers | RAM storage, 256 MiB: up / down | RAM storage, 1 GiB on a PCIe 4 NVMe: up / down | CLI, 2 GiB on NVMe, 5 storages, k=3: up / down | Linux (WSL), 256 MiB: up / down |
|---|---|---|---|---|
| 0 | 643 / 804 MiB/s | 627 / 696 MiB/s | 447 / 656 MiB/s | 792 / 976 MiB/s |
| 2 | 633 / 480 MiB/s | | | |
| 4 | 789 / 746 MiB/s | 793 / 702 MiB/s | 517 / 500 MiB/s | 1034 / 1109 MiB/s |
| 8 | 779 / 801 MiB/s | 718 / 789 MiB/s | 492 / 558 MiB/s | |

- Uploads with workers are now faster than without (the plan is read in
  parallel); downloads are about as fast. The download without workers gained
  most (357 to about 700-800 MiB/s) from decoding side by side.
- Storages spread over three SSDs gave the same figures: the disks are not
  the limit. 8 workers bring little over 4, so the cap of 4 stays.
- `MISTARCS_SPEED_WORKERS="0,4,8"`, `MISTARCS_SPEED_MB`, `MISTARCS_SPEED_DIR`
  set the counts, the file size and its folder for the measurement test.

### Open questions

- Should the database text, too, be kept in a worker (it is locked already)?
- ~~`get -o -` decrypts in the main process~~: done (`feat/stdout-worker`). An
  output worker (`mistarcs worker --stdout`) gets the program's standard
  output as its own and answers over its stderr; the segments reach it in
  order, it decrypts each in its arena and writes it out, and its hash piece
  makes up the file hash. A dead output worker ends the restore (part of the
  data may be out already). Segment sizes whose pieces cannot be merged
  still decrypt in the main process.
- Windows: `VirtualLock` is bound to the working set; each worker raises its
  minimum working set by the arena first (`SetProcessWorkingSetSize`).

## Open questions

- A per-user plugin directory in addition to the one next to the binary?
- Built-in Tor (arti) or system Tor only?
- Plugin API for other languages (C header) — when?
- The `local` connector: a plugin with a granted directory, or part of the core?
