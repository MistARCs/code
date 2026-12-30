# MistARCs public alpha: for testing only

This is a **work-in-progress alpha**. It works and has been tested against real
storages, but it is published so that people can **try it, test it and report
problems**, not to keep real data safe. This document lists what is tested and,
above all, where the limits are, so you can judge what this version is and is
not.

**In short:** use throwaway data, keep the original elsewhere, expect formats to
change, and do not rely on the security properties until there has been an
independent review.

## What is tested

Tested by the maintainers, on Windows unless noted:

- Erasure coding, segmenting, encryption and restore, byte-identical, with real
  storages: S3, SMB (Samba and a Hetzner Storage Box), IMAP, WebDAV, FTP, SFTP,
  Google Drive and OneDrive (real accounts).
- Self-healing: a storage switched off during operation is detected, marked
  down and left out; `repair --replace dead=new` moved its fragments to another
  storage and every file was healthy again.
- Parallel upload, download and batch deletion with one queue per storage;
  learned connection limits (`node train`).
- Tor/SOCKS5: SFTP to an onion service from Tails (static Linux build), data
  byte-identical.
- Unit and integration tests in the repository (`cargo test`), plus lab tests
  against local stand-ins for the cloud APIs (`SpareFiles/wsl-testlab`).

Not live-tested yet: Telegram and Dropbox with real accounts, macOS, long-term
operation, very large data sets.

## Security limits

- **No external audit.** The cryptographic design (XChaCha20-Poly1305 per file,
  Argon2id vault, encrypted fragment headers, the wandering database) and its
  implementation have not been reviewed by anyone outside the project. Bugs in
  this area can expose data. Until an independent review, treat every security
  claim as a design goal.
- **No signed or reproducible releases.** There are no official binaries yet;
  build from source and check what you build. Plugins are loaded from the
  folder next to the program: whoever can write there can change what runs.
- **Metadata is visible to the storages.** Standard mode stores one set of
  fragments per file: a provider sees the number and size of fragments and
  when they are written, which hints at file sizes and activity. Uniform,
  padded containers for privacy mode, chaff and size classes are planned, not
  built. The wandering database's fragments are currently smaller than data
  fragments and can be told apart by size.
- **Anti-forensics only on Tails, and not packaged.** RAM-only operation without
  traces is a goal for the Tails edition only; there is no Tails package yet.
  On Windows, macOS and mobile systems the operating system caches data by
  design; MistARCs makes no anti-forensic promise there.
- **Second factor on Linux.** The YubiKey works on Windows and macOS; on Linux
  and in the static Tails build only its backup secret works so far.
- **Credentials and nodes.** In local mode the nodes (providers, hosts, user
  names) are kept in the encrypted `nodes.vault`, their secrets in the
  encrypted `secrets.vault`; `config.toml` holds only settings. Privacy and
  remote mode take them from an encrypted node file (e.g. on a USB stick,
  opened with password + second factor, held in RAM) or from nodes typed
  into the shell (RAM only); privacy mode never writes nodes to the
  computer. Tested on Windows in the lab, not yet in Tails.
- **Containers (privacy mode).** Storages keep only 4 MiB containers there;
  new files fill partly used containers first, and `defrag` packs them when
  removed files leave them half empty. Tested on Windows in the lab.
- **Format changes.** Formats still change between alpha versions. Example:
  since the encrypted node file, a `[nodes]` section in `config.toml` is no
  longer read in local mode, so test setups made with an older version have
  to add their nodes again.
- **Cloud app registrations.** OneDrive uses the MistARCs app registration;
  publisher verification with Microsoft is open. Google and Dropbox have no
  verified MistARCs app yet: you need your own developer app, and providers
  restrict apps in testing mode. Outlook.com and Microsoft 365 mailboxes sign
  in with OAuth (XOAUTH2, provider `outlook`), tested live with an
  Outlook.com mailbox; Microsoft 365 business mailboxes are not tested yet.

## Reliability limits

- **Formats may change.** Catalog, database and fragment formats can still
  change between versions; old data is converted where possible, but there is
  no compatibility promise during the alpha. A format bug can make data
  unreadable: one such bug (the wandering database not being found after a
  format change) was found and fixed during these tests.
- **Not your only copy.** Erasure coding survives the loss of `n - k` storages,
  not a bug in the program, a lost master password or a lost `vault.json`.
  Without the password and the vault (or the wandering database with its second
  factor) the data cannot be decrypted, by anyone. Keep a backup of
  `vault.json` and of the originals.
- **Storages that fail together.** Storages on one server or at one provider
  are one risk. Mark them with the node option `site`; placement then warns
  when one site holds more fragments than may be lost.
- **No resumable transfers.** An interrupted upload is rolled back, an
  interrupted download starts again.
- **Deleting.** `rm` deletes right away, with one queue per storage; fragments
  on a storage that is down at that moment stay behind (`orphans` finds and
  deletes them later). Google Drive and OneDrive move deleted fragments to
  their trash, which still counts against the quota until the provider empties
  it. Throttled batch requests fall back to single requests instead of waiting
  for the provider's retry time.
- **Shared storage folders.** Do not let two vaults use the same storage
  folder: `orphans` would see the other vault's fragments as orphaned.

## Legal and provider terms

Using mailboxes, chat services or consumer cloud drives as object storage may
conflict with a provider's terms of use; check them for the services you add.
Nothing in this project is legal advice.

## Platforms

- Windows: main development platform.
- Linux: static build (musl), tested in WSL and Tails.
- macOS: the YubiKey path is tested, the client as a whole is not.
- Explorer integration, FUSE mount, Android, iOS, team server: planned.

## Reporting problems

Open an issue on GitHub with the version (`mistarcs version`), the command,
the output (with `--json` if possible) and the storage kinds involved. Never
post passwords, tokens, codewords, `vault.json` or catalog files: replace them
with placeholders. The issue form asks for all of this.

**Security problems** do not belong in a public issue: report them privately,
as described in [SECURITY.md](SECURITY.md).

See [ROADMAP.md](ROADMAP.md) for what is planned and
[the project page](https://mistarcs.github.io/#progress) for the build status.
