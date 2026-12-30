# History

MistARCs was developed in a repository whose history was not carried over.
This repository starts with the state of the public alpha (2026-12-29). What
happened before, in short:

## 2026-12-18 to 2026-12-19: core
- Erasure-coding engine (Reed-Solomon, k of n), XChaCha20-Poly1305
  encryption, the wandering database and the first CLI
- Four operating modes and a system policy
- SOCKS5/Tor proxy layer, SFTP backend

## 2026-12-21 to 2026-12-22: robustness, Tor, plugins
- WSL connector lab: all five self-hosted connectors pass
- Scan (scrubbing) and read repair; `ask:` credentials; weighted placement
  (`put --shards`); offline jurisdiction detection
- Static Linux build (musl, rustls); CI for lint, tests, musl and Windows
- Tails 7.19.1: static binary, Tor to an onion service; proof that all
  connector traffic goes through Tor
- Plugin system: SDK, native loader, host API; trust model (official plugins
  load, own ones after activation)
- WASM loader (sandboxed, runs in the static/Tails build); host API 1.1
  (HTTP, clock) and 1.2 (read with a time limit, file options, a small WASI
  subset)
- Every connector became a plugin: local, FTP/FTPS, WebDAV, S3, IMAP,
  Telegram, SFTP, OneDrive, Google Drive, Dropbox; the program itself
  contains none
- Experimental transformers: fragments stored as video (picture and sound
  carry data), node option `transform = "video"`

## 2026-12-23: sign-in
- `env:` values from env files; `mistarcs oauth` for Google Drive, OneDrive
  and Dropbox

## 2026-12-27: accounts and security providers
- `mistarcs account`: assistant driven by the plugin manifest, secrets
  encrypted in `secrets.vault`
- SMB plugin with its own SMB 3.1.1 client (signing; encryption where the
  share demands it or on request)
- Database second factor (codeword or YubiKey OATH with touch); security
  provider plugins (YubiKey, TPM unlock aid on Windows and Linux); privacy
  mode refuses the TPM aid
- CLI reference generated from the help texts (`docs/cli.html`)

## 2026-12-28: day-to-day use
- Plugins with an embedded manifest (start in about 50 ms); `mistarcs shell`
  with line editing, completion and an in-memory history
- OneDrive ships the MistARCs app registration
- Node option `max_file_size`; progress for check, repair, move and delete;
  parallel repair; `health --quick`
- Virtual file system: directories, shared contents, attributes, settings;
  catalog and database format 2; shell navigation and file commands
- Fast deletion and uploads: one queue per storage, batch deletion
  (`delete_many`: IMAP, Google Drive, OneDrive), live table per storage,
  work plan with shared encoded segments within `max_ram`
- Hints (a backend's own id per fragment, used by Google Drive)
- Portable home next to the program (`init --portable`)
- `node train`: learns how many parallel connections a storage profits from

## 2026-12-29: public alpha
- `node train`: separate numbers for uploads and downloads, `--test`, `--set`
- Dead storages are marked down in the database and left out until they
  answer again
- `orphans`: find and delete objects no file refers to
- Fix: the wandering database is found again after the format change
- Node option `site`: storages that fail together
- Build info (`version`: branch, commit, build date)
- ALPHA.md (what is tested, where the limits are), ROADMAP, command reference
- IMAP sign-in with OAuth (XOAUTH2) for Outlook.com and Microsoft 365;
  account assistant with providers (presets such as `outlook`)

## 2026-12-30
- Deletion queue: removed fragments stay in the database until their storage
  confirmed the deletion; `pending` shows and works through the queue
- IMAP moves from experimental to consumer storage after the live tests
- Secrets hardened: no plain-text secrets in config.toml any more, `oauth`
  writes into the vault, `account secure` moves older plain-text secrets
  into the vault
- Issue forms for bug reports and suggestions; SECURITY.md with private
  vulnerability reporting
- Shell: `rm` gives the prompt back at once and deletes in the background
- Encrypted node file: in local mode the nodes live in `nodes.vault`, no
  longer in `config.toml` (a `[nodes]` section from older versions is not read
  any more)
- Trash as an option: `rm` moves to `/.trash`, `trash list/restore/empty`,
  emptied after `trash.days` (0: only by hand)
- Privacy mode: nodes from an encrypted node file (`--nodes-file`, e.g. on a
  USB stick, opened with password + second factor) or typed into the shell
  (RAM only); nothing about the nodes stays on the computer
- Privacy mode, containers step 1: storages keep only objects of one size
  (4 MiB containers, random padding); data keys only in the catalog, so
  removing a file makes it unreadable at once
- Database in-use marker: a second client does not write while another one
  does; a crash locks nobody out for more than 2 minutes (`--take-over`)
- Fix: a second database write in the same command (e.g. `rm` in remote mode)
  no longer reports a change by another device
- Containers step 2: new files fill partly used containers first; fill level
  per storage; `defrag` packs half-empty containers and is suggested when
  it saves at least 3 of them

## Thanks
- [u/carwash2016](https://www.reddit.com/user/carwash2016/) on Reddit, for the
  security review of the public alpha that prompted the hardened secrets, the
  encrypted node file and the private node file of the privacy mode
