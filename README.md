# MistARCs Client

Distribute files across many storage nodes. If some of them fail, you still get your data back.

MistARCs splits every file into segments, erasure codes each segment with
Reed-Solomon into `n` fragments and stores each fragment on a different node.
Any `k` of the `n` fragments restore the segment. On the nodes, fragments only
carry GUIDs as names.

> **Status: public alpha, for testing only.** It works and has been tested
> against real storages, but the code has not been reviewed or audited, formats
> may still change and there are no signed releases. Use throwaway data and keep
> your originals elsewhere. The limits are listed in **[ALPHA.md](ALPHA.md)**.

## Layout

| Path              | Content                                                      |
|-------------------|--------------------------------------------------------------|
| `crates/core`     | engine: segmenting, erasure coding, fragment format, catalog, health, repair, move |
| `crates/backends` | storage connectors                                           |
| `WIndows/cli`     | `mistarcs` command line client                               |
| `Linux/`, `Android/` | platform clients (planned)                                |

## Supported node kinds

Every connector is a **plugin** (`plugins/storage-<kind>`, shipped as
`plugins/storage_<kind>.wasm` next to the program, or as a native library);
the program itself contains none. Install only the ones you use.

| kind       | class        | implementation (plugin)                     | notes |
|------------|--------------|---------------------------------------------|-------|
| `local`    | professional | files in a directory                        | tests, USB drives, NAS shares |
| `s3`       | professional | S3 REST API, Signature V4                   | any S3 compatible storage |
| `ftp`      | professional | FTP and explicit FTPS                       | `ftp://` or `ftps://` endpoint |
| `sftp`     | professional | SSH/SFTP (russh, pure Rust)                 | needs `host_key`; no system `ssh` needed |
| `webdav`   | professional | WebDAV                                      | Nextcloud, ownCloud, ... |
| `smb`      | professional | SMB 3.1.1 (own client, no mount)            | Samba, Windows, NAS; signed, encrypted (AES-GCM) where the share demands it |
| `onedrive` | consumer     | Microsoft Graph                             | OAuth refresh token required; `delete = permanent` (default) or `trash` |
| `gdrive`   | consumer     | Google Drive API v3                         | OAuth refresh token required; `delete = permanent` (default) or `trash` |
| `dropbox`  | consumer     | Dropbox API v2                              | OAuth refresh token required |
| `imap`     | consumer     | fragment = mail, base64 text in the body    | `tls = implicit` (993), `starttls` or `none` (143); password or OAuth (XOAUTH2, e.g. Outlook.com); default 1 connection, max 16 MiB per fragment |
| `telegram` | experimental | fragment = bot document in a chat           | no listing, default max 20 MB per fragment |

Options, data layout and node fingerprints are the same as in the versions
before the plugins, so existing nodes keep working without moving data.

## Modes and policy

`[defaults] mode` selects one of four operating modes (legacy `edition = "team"`
still maps to team):

| mode | meaning |
|------|---------|
| `privacy` | remote-only — no local vault or catalog; everything lives in the wandering database. Meant for Linux / Tails. |
| `single` | local vault + catalog (default), the database mirrored on the storages after every change. |
| `team` | professional storage only (S3, FTP, WebDAV, local/NAS). |
| `enterprise` | like team, plus stricter governance (audit, emergency keys — planned). |

**Privacy mode on Windows is for testing only.** Windows cannot meet the
guarantees by design (plaintext cache, OS traces, no real memory locking); the
client prints a clear warning and does not treat it as production-safe.

**What stays in RAM.** MistARCs keeps secrets out of swap and the page file
by locking them into memory:

- **Privacy mode locks the whole process** (`mlockall`) when the system allows
  enough locked memory for it: about the transfer buffers (`max_ram`) plus
  512 MiB. Then nothing of MistARCs ever reaches swap: not the keys, not the
  database, not the file data passing through.
- **Otherwise the secrets are locked one by one:** the keys, the master
  password, the database locator and the decrypted database (catalog and
  account credentials as they come from the stick file). Copies in parsed
  structures are not covered then. This is also what the other modes do.
- **File data goes through worker processes**, in every mode: MistARCs
  starts itself again as 2 to 4 workers (cores minus one), each with its own
  locked 6 MiB arena, within the usual 8 MB limit per process. They read,
  hash, encrypt and erasure code what `put` sends, and decrypt and write what
  `get` brings back; the main process only ever sees ciphertext. Workers get
  their secrets through a pipe, load no plugins and open no connection.
  `defaults.workers` sets their number (`0` = none, also in `db config`).
  They cost no speed worth mentioning: measured about 790 MiB/s up and
  750 MiB/s down with 4 workers, 640 / 800 without (details in
  ARCHITECTURE.md), far above what internet connections carry. The fragments
  (ciphertext only) reach the main process through shared memory. If no
  worker starts, MistARCs says so and carries on in the main process.
  `get -o -` (to standard output) goes through one more worker that writes
  the file to the program's output in order.
- **How much may be locked** is the system's limit, `ulimit -l`. A normal
  user usually gets 8 MB, enough for the secrets, not for the whole process.
  It can be raised in `/etc/security/limits.conf`, e.g.
  `youruser - memlock unlimited` (log in again), which needs root once.
- **When it matters:** only on a system that swaps to a disk. If privacy mode
  finds disk swap, a limit too small for full locking and the workers
  switched off, it says so once and names the ways out: raise the limit, use
  encrypted swap, or none.
- **Tails** swaps only into compressed RAM (zram), never to a disk, and
  forgets everything at shutdown; the 8 MB limit there does not leave
  anything on a disk. Raising the limit would need root, and root cannot use
  Tor in Tails, so the secrets are locked one by one there.
- In privacy mode the process also leaves no core dump and, on Linux, cannot
  be inspected by other processes of the same user (`PR_SET_DUMPABLE`). A
  lock the system refuses is reported once; MistARCs carries on.

Team/enterprise allow only professional storage. The development override
`[dev] allow_any_storage_class = true` (or `MISTARCS_DEV_ALLOW_ANY_STORAGE=1`)
lifts that for tests and prints a warning on every run. `node list` and
`node remove` always work, so forbidden nodes can be removed.

**Policy (managed deployments):** an administrator can place a read-only
`policy.toml` at `%ProgramData%\MistARCs\policy.toml` (Windows) or
`/etc/mistarcs/policy.toml` (Linux). It overrides the user configuration and
cannot be changed by the user. Deploy it any way you like — GPO, Intune,
Ansible, Puppet, Landscape or a package.

```toml
[policy]
mode = "team"                      # force a mode
require_professional_storage = true
forbid_dev_override = true         # disable the dev storage override
# max_ram = "4GB"
note = "Managed by Example Corp IT"
```

A registry-based source on Windows can be added later; a file is enough and
every deployment tool can place it.

Only `local` is covered by automated tests so far. The other connectors compile
but still need to be tested against real accounts.

## Build (Windows)

Requirements: Rust (stable) and the Visual Studio Build Tools with the
"Desktop development with C++" workload.

```powershell
rustup override set stable-x86_64-pc-windows-msvc
cargo build --release
cargo test --workspace
```

The binary is `target\release\mistarcs.exe`.

## Debian package and APT repository (alpha test channel)

`packaging/deb/build-deb.sh` builds `mistarcs_<version>_amd64.deb`: the
static program (`/usr/bin/mistarcs`, runs on Debian, Ubuntu and Tails) and
the official plugins as WASM (`/usr/lib/mistarcs/plugins/`, an official
plugin folder the program already searches). Needs Rust with the targets
`x86_64-unknown-linux-musl`, `wasm32-unknown-unknown` and `wasm32-wasip1`,
`musl-tools`, `clang` (for the SFTP plugin) and `dpkg-deb`. It builds the last
commit (HEAD) from a fresh clone, so the package matches its commit exactly;
uncommitted changes are left out (and named).

`packaging/deb/publish.sh <checkout of MistARCs/apt> <package.deb>` puts the
package into the repository, writes the index and signs it (`InRelease`,
`Release.gpg`) with the repository's key on this machine; the private key
never goes to GitHub. Then commit and push the checkout: GitHub Pages serves
it at `https://mistarcs.github.io/apt`. From Windows, with the key in WSL's
root account, `packaging\deb\publish-windows.ps1 [-Build]` does all of it: builds
(with `-Build`), signs (gpg asks for the passphrase in that window), commits
and pushes; `-DryRun` shows the steps, `-NoPush` stops before pushing.
`-CredentialTarget <entry>` takes the passphrase from that entry of the Windows
Credential Manager (module CredentialManager) and hands it to gpg through stdin
(`publish.sh --passphrase-stdin`); any program under your Windows account can
read such an entry. How to add the source:
[MistARCs/apt](https://github.com/MistARCs/apt).

In Tails the source must be a real entry under `/etc/apt/sources.list.d`:
Tails' Additional Software checks every installation against the system's
package lists, so a source given only on the command line fails there.

## Quick start

```powershell
mistarcs init                                   # creates %APPDATA%\MistARCs: config + vault; asks for a master password and a second factor (codeword or YubiKey)
mistarcs account add gdrive                     # assistant: asks what the plugin needs, signs in, tests, keeps the secrets encrypted
mistarcs account add onedrive
mistarcs account add dropbox
mistarcs account add s3                         # e.g. a bucket at a fourth provider
mistarcs node add disk1 --kind local --opt path=D:\nodes\disk1    # more storages on top: any provider, also the same again
mistarcs node list                              # PROVIDER column; says when fewer than 4 providers are there
mistarcs node test

mistarcs put report.pdf /work/report.pdf
mistarcs ls -l
mistarcs get /work/report.pdf -o report.pdf
```

**Four providers at least.** MistARCs stores files only once storages at four
different providers are configured: one provider alone must never be able to
lose or hand over a file. On top of that the choice is free: more storages of
the same provider for more space, fast and slow ones for speed (uploads and
downloads run in parallel), several for more safety. A good mix is several
storages at each of several providers, e.g. three each at Microsoft, Google and
Dropbox plus a fourth provider. The provider is guessed offline from the kind
and the host (Google Drive and Gmail count as one, Google); `provider=<name>`
on a node overrides the guess, e.g. for your own NAS or server. Reading
(`ls`, `get`) always works.

**A new computer.** In local mode the database (vault and catalog) is written
to your storages after every change, once the four providers are there. If the
computer dies, `mistarcs init --restore` on the new one asks for the master
password and the second factor; add your storage accounts again (`account add`,
the same accounts), then `mistarcs db pull` finds the database on them and
brings vault and catalog back. Nothing else is needed: no backup of
`vault.json`. Before the database is on the storages (fewer than four
providers, or `[db] mirror = false`), `vault.json` is the only way back.

**Before adding storage:**

- **Use dedicated accounts.** The safest way is a cloud account (or mailbox,
  bucket, share) used only for MistARCs. It works with an account in daily use
  too, but MistARCs fills it with fragments, and a full storage can stop its
  other use: a full mailbox, for example, no longer receives mail.
- **Know the quotas.** Find out beforehand how much space each storage has and
  how much of it MistARCs may use, and enter that as `size` when the assistant
  asks (or later with `account set <name> size=...`). Many storages report their
  space themselves (see [Uploading](#uploading)); some do not (S3, FTP, IMAP
  servers without QUOTA), and some share their space with other services
  (Outlook.com: mail attachments count against the 5 GB Microsoft storage that
  OneDrive uses too, which is why the IMAP plugin stores fragments as mail
  text, not as attachments; checked live: such mails count against the mail
  storage, not the Microsoft storage).
- **Privacy mode, hiding among real data:** whoever wants to hide the fragments
  among their own (or decoy) data uses accounts in daily use on purpose. Then
  keep `size` well below what is free there, so your own use never runs out of
  space; `account add` points this out in privacy mode.

Nodes and secrets: `account add` and `node add` keep the nodes encrypted in
`nodes.vault` and their secrets in `secrets.vault` (both in the home, keys
derived from the vault's master key); `config.toml` holds only settings. A
secret can also be given as `env:VARIABLE` (read from an environment
variable) or `ask` / `ask:Label` (asked for at runtime).

**Home directory** (configuration, vault, catalog), in this order: `--home
<dir>`, then `MISTARCS_HOME`, then a folder `home` next to the program
(portable, e.g. on a USB stick: `mistarcs init --portable` creates it), then the
system default (`%APPDATA%\MistARCs`, `~/.config/mistarcs`). The shell shows
which one it uses; without a vault, the error names the home and where it came
from.

### Quick start in Tails

In Tails MistARCs runs in privacy mode by itself: it goes through Tor (one
circuit per storage), keeps nothing on the computer and needs no
`config.toml` when the second factor is a codeword. Everything it keeps lies
in one encrypted **stick file** on a USB stick of your choice.

1. **Start Tails** with an administration password and connect to Tor.
2. **Install MistARCs** from the APT repository, as described in
   [MistARCs/apt](https://github.com/MistARCs/apt) (section "Tails"; compare
   the key's fingerprint). Tails forgets the installation at shutdown unless
   its Persistent Storage keeps it ("Additional Software"; not yet tested
   with MistARCs).
3. **Work as the desktop user `amnesia`**, not as root: in Tails only
   amnesia may use Tor, as root every storage fails with "proxy unreachable".
4. **Open a shell on the stick file.** It is created by the first account;
   the master password and the codeword you give then open it from then on:

   ```sh
   mistarcs --nodes-file /media/amnesia/STICK/nodes.mistarcs shell
   ```

5. **Add storages at four providers at least** (in the shell, without
   `mistarcs` in front; the names a1 to a4 are examples, without `--name`
   the assistant asks), then name the ones that may hold the database:

   ```text
   account add s3 --name a1
   account add imap --name a2
   account add webdav --name a3
   account add sftp --name a4
   node list
   db config db.nodes=a1,a2,a3,a4
   ```

6. **Create the database** and choose where it stays between sessions
   (asked, no default; see [the stick](#privacy-mode-the-database-on-the-stick)):
   only on the stick (a dead man's switch: without the stick nothing can be
   restored) or on your storages (`db store` at the end, `db fetch` next
   time). `db new` also offers a decoy database.

   ```text
   db new
   put /home/amnesia/report.pdf /report.pdf
   ls -l
   get /report.pdf -o /home/amnesia/report-back.pdf
   ```

7. **Finish:** with "storages" chosen, `db store`, then `exit`. Keep a second
   copy of the stick file (`db copy <path>`), above all with "stick" chosen.

Downloads use the fastest storages. Tor makes every storage slower than
usual. A server of your own can be an onion service; SFTP to one was tested in
Tails.

## Commands

| Command | Purpose |
|---------|---------|
| `init` | create home directory, sample configuration and vault |
| `vault passwd / status` | change the master password, check the vault |
| `account add <plugin> / list / test / reauth / remove` | storage accounts: assistant, sign-in, secrets in the vault |
| `node list / add / remove / test` | manage nodes, show fragments per node |
| `node train <name> [--max N] [--size 1MB] [--test N] [--set N \| --set-up N --set-down N] [--reset]` | learn how many parallel connections a node profits from, for uploads and downloads (kept in the database) |
| `oauth google / onedrive / dropbox` | get a refresh token into `secrets.env` (without the assistant) |
| `plugins list / activate <file> / deactivate <file>` | official and own plugins; activate your own |
| `put <file> [path] [--nodes a,b,c] [-k N] [--shards N] [--overwrite] [--manifest-out f]` | upload (into the current directory, or into `path` if that is a directory) |
| `get <path> [-o file\|-] [--repair]` | download (`-` = stdout); `--repair` heals what it finds |
| `export <path> -o f [--password]`, `import f [--as path]` | manifest files |
| `vault slot list / add / remove` | key slots |
| `db push [--new] / status / pull [--merge]`, `--remote` | wandering remote database |
| `db new / store / fetch / copy / config` | privacy mode: the database and its settings on the stick |
| `ls [-l] [-R] [-t] [-S] [path…]`, `cd`, `pwd`, `md`/`mkdir [-p]`, `rd`/`rmdir` | virtual file system: directories (see below) |
| `mv <src…> <dst>`, `cp [-r] <src…> <dst>`, `rm [-r] [-f] <path…>` | move, copy (no upload), delete; wildcards `*` `?` |
| `attr [+r\|-r\|+i\|-i] [--until DATE] [-R] <path…>` | attributes: read-only, immutable (optionally until a date) |
| `tree`, `du`, `find <pattern> [dir]`, `info <path>` | look around |
| `settings [key] [on\|off]` | settings stored in the database |
| `lcd`, `lpwd`, `lls` | the local side (where `put` reads and `get` writes) |
| `health [path] [--deep \| --quick]` | check presence (or integrity) of all fragments; `--quick` lists each storage once instead of asking per fragment |
| `repair [path] [--replace dead=new] [--deep]` | recreate missing or broken fragments (checks like `health --quick`, `--deep` reads all) |
| `scan [prefix] [--deep] [--max-files N] [--repair]` | scrub files oldest-first, resumable, optionally healing |
| `orphans [--node NAME] [--delete [-f]]` | find objects on the storages no file refers to any more, delete them with `--delete` (the wandering database is never touched) |
| `pending [--run] [--node NAME] [--drop -f]` | the deletion queue: fragments of removed files whose storage did not answer yet; `--run` deletes them now, `--drop` forgets the queue of a storage that is gone for good |
| `move-fragments --from a --to b [--prefix /x]` | move fragments between nodes |

### Shell

```powershell
mistarcs shell
mistarcs> account add s3 --name s3
mistarcs:/> md -p work/2026
mistarcs:/> cd work/2026
mistarcs:/work/2026> put report.pdf
mistarcs:/work/2026> ls -l
mistarcs:/work/2026> cd ..
mistarcs:/work> lock          # forget password, keys, asked secrets and the current directory
mistarcs:/work> exit
```

The same commands without `mistarcs` in front. The shell asks for the master
password at its start (remote mode: also the second factor) and loads the
catalog and plugins, so the first command answers as fast as the others;
three wrong passwords, or no vault yet, and it starts locked. The master
password, the unlocked vault, the database locator (no second factor again)
and the loaded plugins stay in memory until `lock` (`unlock` asks again) or
`exit`; nothing is written.

On a terminal the shell edits lines and completes with Tab: commands,
subcommands, options, paths in the virtual file system (relative to the
current directory) and local paths (`put`, `lcd`, `lls`, `-o`). The arrow keys
go through the history, which is kept in memory only (it holds file names);
lines with a password, secret, token, key or codeword stay out of it. With
redirected input the shell reads plain lines, for scripts.
Global options go before `shell` (`mistarcs --remote shell`). Single
commands work as before, for scripts.

All commands support `--json`. Exit codes: `0` ok, `1` error,
`2` partial success or degraded (still readable), `3` data lost.

### Virtual file system

Files live in directories, as on Linux. In the shell `cd` changes the
current directory (`cd docs`, `cd ..`, `cd ../..`, `cd /`, `cd -`) and every
command takes paths relative to it; outside the shell paths start at `/`.
`ls` shows only the directory itself (directories end in `/`); `ls -l` adds
the attribute, the number of entries sharing the content, size and date.

- **`cp`** creates a new entry on the same content: nothing is uploaded.
  Overwriting one of them later gives only that one new content; the
  fragments go when no entry uses them any more. `health` and `repair`
  check every content once.
- **`mv`** changes only the catalog, for files and whole directories.
- **`rm -r`** asks before it deletes (with `-f` it does not); `rm` on a
  read-only file asks too.
- **Trash (optional, off by default):** `settings trash on` makes `rm` move
  files and directories to `/.trash` instead of deleting them; their
  fragments stay until the trash lets them go. `trash list` shows what lies
  there (when it was deleted, size, when it goes, where it was); `trash
  restore <id or old path>` puts it back (`--to <path>` elsewhere, e.g. when
  the old place is taken); `trash empty` deletes everything for good,
  `trash empty --expired` only what is older than `trash.days`. `settings
  trash.days N` (default 30) lets every `rm` delete entries older than N days
  for good; `0` empties the trash only by hand. `rm --purge` deletes at once
  even with the trash on, and `rm` inside `/.trash` deletes for good.
  Immutable files never land there (they are not removed at all). Deleting
  for good goes through the deletion queue, in the shell in the background.
- **Attributes:** `rw` (default); `r` read-only: no overwrite, but rename,
  move and delete stay possible; `i` immutable: no overwrite, move or delete,
  not even by `rm -rf /` (the file and the directories on its path stay),
  optionally until a date (`attr +i --until 2027-06-30 file`). Removing `i`
  asks for the master password again (`settings immutable.password off` to
  switch that off, which asks too). New files take the attribute of their
  directory; `-R` changes everything below a directory. These attributes
  protect against mistakes, not against someone holding the master password.
- Directories, attributes and settings are part of the catalog and the
  wandering database (format 2). An older catalog is converted when it is
  first opened; older program versions cannot read it afterwards.

### Uploading

An upload first reads the file once (a checksum per segment and of the whole
file: the work plan). Then every storage gets its own queue and sends its
fragments without waiting for the others: fast storages are done early while
slow ones still work; the file is stored when the last one is done. An
encoded segment stays in RAM until every storage has sent its fragment of it
(within `max_ram`); a storage that falls further behind reads and encodes its
segment again, and every read is checked against the plan. On Windows the
file is locked against writers during the upload, and a file another program
has open for writing is refused.

Before an upload every storage is asked how much space it has left (at most
15 s; one that does not say is used as before). A storage without room for a
fragment (its share of the file, a little overhead and room for one
container) gets none and is named in a note; with `--nodes` the upload is
refused instead. A storage that is 90 % full or more is reported with a
warning, here and in `node list`, whose SPACE column shows free and total
space (JSON: `quota` with `total`, `used`, `free`, `used_share`, `unlimited`).

**When a storage runs full during an upload** (a quota or a disk that the
check beforehand did not foresee, or a storage that does not tell its space),
its fragments go to another storage instead of failing the upload: first one
that this file does not use yet (emptiest first), then one of the file's own,
as long as no storage holds more than n - k fragments of a segment. The upload
names the storage that ran full and where its fragments went; only if no
storage may take them is the upload rolled back. Storages say "full" in their
own way, which the plugins recognize: HTTP 507 (WebDAV, OneDrive, S3-compatible
servers), Google Drive `storageQuotaExceeded`, Dropbox `insufficient_space`,
IMAP `[OVERQUOTA]`, FTP 452/552, SMB disk full or quota exceeded, a full local
disk. With `--nodes` only the named storages are used.

Every account may have a `size`: how much space MistARCs may take there (e.g.
`500G`, `2T`), kept with the node. It is the space on the storage, not the
amount of file data: MistARCs counts what its fragments really take there
(a mail, for example, holds about a third more than its fragment, because of
base64), so for a 15 GB mailbox used only by MistARCs a `size` a little below
15G is right. It caps what the storage reports, and what counts against it is
what MistARCs keeps there. S3 and FTP report no limit of
their own, so `account add` asks for it there; a value larger than the real
space lets the storage run full. Other accounts may leave it empty.

Storages that still do not tell their space (older plugins, servers without a
quota) are marked "no quota" in `node list`; S3 and FTP accounts from before,
which have no `size` yet, are marked "no size" and count as unknown too. `settings space.unknown` decides
what an upload does with them: `last` (default) uses them only when the
storages with known space are not enough, `normal` uses them like any other,
`explicit` only when named with `--nodes`.

### Parallel connections per storage

How many requests a storage handles at once differs a lot (a mailbox may
allow one session, a cloud drive many). `node train <name>` stores, reads
and deletes test objects the size of fragments with 1, 2, 4, 8, ... connections
until the throughput stops growing clearly (by 15 %) in both directions or
the storage refuses (e.g. HTTP 429). For uploads and for downloads each it
keeps the smallest number of connections within 10 % of that direction's best
throughput in the database (it travels with it): `put` uses the upload value,
`get` the download value, checks, repairs and deletes the larger one. A
`streams` or `max_concurrency` option you set yourself stays the upper limit.
`--test N` measures only N connections and shows them next to the stored
values without changing anything; `--set N` stores a number for both
directions by hand, `--set-up N` / `--set-down N` for one; `--reset` forgets
them.

### Watching uploads and downloads

On a terminal, `put` and `get` show a table that is redrawn while they run:
one line per storage with its fragments (upload: done/planned), bytes, speed
per connection and the number of connections, plus marks such as `slow`.
At the end the table gives way to a summary with the same lines. Nothing is
drawn when the output goes to a file or a pipe.

### Deleting

Deleting and checking run one queue per storage, all storages at once, each
with as many connections as its `streams` option allows; a slow storage no
longer holds up the others. A plugin that declares batch deletion in its
manifest (`batch_delete`: `imap`, `gdrive`, `onedrive`) gets the fragments in
batches (up to 100) and deletes them with a few requests (IMAP: one search per
50 names and one EXPUNGE; Google Drive: one listing of the folder for the file
ids, then batch requests of up to 100 calls; OneDrive: `$batch` with up to 20
DELETEs); every other storage deletes one
fragment at a time per connection. `rm` shows the same live table as `put`
and `get` (fragments per storage, fragments per second) and deletes the
fragments of all removed files in one go. Test
with a 30 ms round trip to the IMAP server, 115 fragments there: 37 s before,
under 5 s now.

**Deletion queue.** `rm` first records the removal together with the
fragments to delete in the database (the deletion queue, part of the
catalog and of the wandering database), then deletes them. A fragment leaves
the queue only once its storage confirmed the deletion, so a storage that does
not answer keeps its fragments queued instead of leaving them behind. Every
`rm` works through the whole queue, also what earlier commands left; storages
marked down are left out until they answer again. `pending` shows the queue
per storage (fragments, queued since, state); `pending --run` deletes now
(`--node NAME` tries that storage even if it is marked down); `pending --drop
--node NAME` forgets the queue of a storage that is gone for good (its
fragments stay where they are). Deleting a fragment twice is harmless, so a
queue that could not be shortened in the remote database is simply tried
again. `orphans` does not count queued fragments.

**In the background (shell).** In `mistarcs shell` (local mode) `rm` records
the removal and its fragments in the queue and gives the prompt back at once;
the deletion runs in the background while you go on working. Its result goes
into the catalog before the next command reads it ("background deletion
finished: …"); a second `rm` meanwhile starts its own job and leaves out what
the first one is deleting. `pending` shows what is being deleted in the
background. `exit` waits for running deletions and records them; a locked
shell leaves them in the queue for later. Outside the shell, and in remote
mode, `rm` waits as before and shows the live table.

### Keeping data healthy

- **Read-repair:** `get --repair` heals exactly the fragments this download
  found missing or corrupt (it reconstructs them from the survivors and
  re-uploads) — it is opportunistic, it only fixes what the read happened to
  touch.
- **Quick check:** `health --quick` asks every storage for one listing and
  compares it with the catalog: a few requests instead of one per fragment.
  It only checks presence; storages that cannot list (Telegram) are asked
  fragment by fragment.
- **Dead storage:** a storage that does not answer (two failed requests, each
  retried, or one failed listing) is marked down in the database and reported
  once. Its fragments are then left out without asking it again: checks report
  them at once, downloads use the others, uploads place on the remaining
  storages. It is asked again every 5 minutes (or at once with `node test`);
  when it answers it is taken off the list. `node list` and the start of the
  shell show the storages that are down. `repair` checks like `health --quick`
  (`--deep` reads every fragment), and `repair --replace dead=new` moves the
  fragments of a dead storage to another one. Output is one line per storage
  and kind of problem; `--json` lists every fragment.
- **Orphaned objects:** `orphans` lists every storage once and reports the
  objects no catalog entry refers to (e.g. fragments left on a storage that was
  down during `rm` or `repair --replace`, or test objects of an interrupted
  `node train`); `--delete` removes them after asking. Storages released for
  the wandering database are only checked once the database itself has been
  found with the password and second factor (all names it could use are kept);
  otherwise they are skipped. Fragments of another vault on the same storages
  count as orphaned too, so do not share storage folders between vaults.
- **Scan / scrubbing:** `scan` walks the files **least-recently-scanned first**
  and remembers when each was last checked (`scan.json`), so repeated runs with
  `--max-files N` cover the whole set a bit at a time and resume where they left
  off. `--deep` reads and verifies every fragment; `--repair` heals degraded
  files. In remote/privacy mode no scan state is written locally.

## Encryption (zero knowledge)

Everything is encrypted on the client; nodes only ever see random looking
blobs named by GUIDs.

**Containers (privacy mode).** In privacy mode a storage keeps only objects of
one size: containers of 2 MiB plus 4 KiB (smaller if the storage demands
it; the 4 KiB hold the fragments' headers, so a segment's fragments fit
exactly), filled
with the fragments stored within a short time and padded with random bytes.
A storage sees neither file sizes nor where one fragment ends; a fragment is
`<container>@<offset>+<length>` in the catalog. Storing returns only once the
container is written. The data key of a file is kept only in the (encrypted)
catalog, not in the fragment headers, so removing a file makes it unreadable
at once; its container goes when no file refers to it any more. The
wandering database is stored as plain objects too, but every one of its
fragments is filled up to the container size (inside the encryption), so it
cannot be told apart from a container. Node tests stay plain. Data stored
before containers stays readable.

- **Filling:** a new file first fills the fullest container its fragments
  still fit into; only then a new one starts. The catalog knows every live
  piece of every container (position and length), so the free space is
  always known. A storage cannot extend an object, so filling reads the
  container, puts its live pieces first (pieces of removed files drop out on
  the way), adds the new fragments and writes the whole under a new name (at
  most one container down and up per storage); the catalog then points to the new
  places and the old container goes.
- **Fill level and `defrag`:** `health` shows per storage how many
  containers there are and how full they are. When packing would save at
  least 3 containers on a storage and they are filled less than 75 %, `put`,
  `rm`, `trash empty` and `health` suggest `mistarcs defrag`: it packs the
  live pieces of partly used containers into full ones, in a random order,
  and deletes the old containers (`--node NAME` for one storage).
- **Order and timing:** an upload sends its segments in a random order (the
  same on every storage, so encoded segments are still shared in RAM), and
  every container is written after a random wait of up to 250 ms, so neither
  the order nor the rhythm of the stored objects follows the file.
- **Decoy containers (chaff):** `settings containers.chaff PERCENT` (default
  0: none) mixes containers of pure random bytes into every upload, at random
  places, so the number and the times of the real containers cannot be read
  off a storage. They look exactly like real ones, count against `size`, are
  known to the catalog (so `orphans` keeps them) and stay at that share of the
  containers: the excess, chosen at random, is deleted after an upload; with
  0 the next upload removes them all.
- Still to come: mixed upload order, chaff and the database in size
  classes. `repair --replace` and `move-fragments` leave the old containers
  behind; `orphans --delete` removes them.

```text
password --Argon2id--> key encryption key --unwraps--> master key (random)
master key --> header key (fragment headers), catalog key (local catalog)
per file version: random data key --> XChaCha20-Poly1305 per segment
```

- **Segment by segment:** each segment is encrypted, *then* erasure coded, so
  no fragment contains plaintext. Every segment is bound to its file, position,
  segment count and file size, so segments cannot be swapped, reordered or the
  file truncated unnoticed.
- **Fragment headers are encrypted** too and there is no magic number. Without
  the password a fragment reveals neither which file it belongs to nor its
  position or the file size. The header also carries the file's data key, so
  every file can be restored with the password and `vault.json` alone (catalog
  free recovery will build on this).
- **Catalog** (`catalog.enc`, file names and fragment locations) is encrypted.
- **Maintenance vs. content:** the header key (maintenance) lets software find,
  verify and rebuild fragments; the per-file data keys inside the headers are
  additionally wrapped with a separate content key. A monitoring service can
  get the maintenance key without being able to read any file.
- **Key slots:** several passwords can open the same vault, e.g. a main
  password and a recovery passphrase (`mistarcs vault slot add/list/remove`).
  Hardware keys / passkeys are planned as additional slot factors.
- **Password change** (`mistarcs vault passwd`) only re-wraps the master key of
  that slot; fragments stay valid.
- **The master key** is random and lies wrapped in `vault.json`, and (local
  mode, by default) in the database on your storages, found only with the
  master password and the second factor. Provider logins alone decrypt
  nothing: they reach ciphertext. With `[db] mirror = false`, back up
  `vault.json`: without it the password alone cannot decrypt anything.
- For scripts, the password can be given in `MISTARCS_PASSWORD`. Environment
  variables can be read by other processes of the same user; prefer the prompt.

Encrypted with keys from the master key: the catalog, `nodes.vault` (the
nodes: kinds, hosts, buckets, user names, options) and `secrets.vault` (their
secrets). Not encrypted: `config.toml` (settings only, no nodes) and
`speed.json` (speed measurements per node name).

**Encrypted node file.** In local mode the nodes are kept only in
`nodes.vault`; `node list`, `node add`, `account …` therefore need the master
password too (once per shell). A `[nodes]` section in `config.toml` is not
read in local mode any more: the program says so and asks to add the nodes
again.

**Nodes in privacy and remote mode.** There is no local vault, and nothing
about the nodes may stay on the computer. The nodes come from one of:

- **An encrypted node file, e.g. on a USB stick:** `--nodes-file <file>` (or
  `MISTARCS_NODES_FILE`). It is opened with the master password and the
  database's second factor (codeword or YubiKey: a key derived from the same
  Argon2id result as the database, so it opens before the database is
  found) and held in RAM only; `node add`, `node remove` and `account …`
  write back only to that file. The first `node add` creates it. Secrets lie
  inside the nodes there, as the whole file is encrypted. A found stick alone
  is useless without the password and the second factor.
- **Typed into the shell:** without `--nodes-file`, `node add` and `account
  add` in `mistarcs shell` keep the nodes (with their secrets) in RAM only;
  `lock` and `exit` forget them.
- Remote mode only (not privacy): `[nodes]` in `config.toml` as before
  (secrets as `env:` or `ask`).

The password and the second factor are asked once and open both the node
file and the database. Privacy mode refuses to write nodes anywhere on the
computer.

**The first database without a stick** (remote mode, or privacy mode with
the nodes typed into the shell): with no local vault there is nothing to
push, so `db push --new` creates a new, empty database with a new master key
on the `[db]` nodes. It refuses if a database already answers to the
password and second factor. Without a node file it asks first, since a typo
in the password or the codeword would make a second, separate database; a
node file that opened has already proven both. With a stick, `db new` does
this (see below).

### Privacy mode: the database on the stick

With a node file (`--nodes-file`) privacy mode keeps the **database on the
stick** while you work, and in **exactly one place at a time**: on the stick
or on the storages. Every change is written to the stick at once; nothing of
the database travels over the network while you work, so commands stay fast
over Tor however large the collection grows.

```text
mistarcs db new              # a new, empty database on the stick
mistarcs db status           # where it is: stick, storages (or both after an interrupted move)
mistarcs db store            # move it to the storages: written once, read back, removed from the stick
mistarcs db fetch            # move it back: written to the stick, read back, deleted on the storages
mistarcs db copy <path>      # a copy of the stick file, e.g. on a second stick
mistarcs db config           # the settings the stick file keeps (see below)
```

**Decoy vault.** `db new` offers a decoy database: a password and codeword
of its own open a complete, harmless database on the same stick, for the
case that somebody forces you to give up a password. Put believable files
into it (start with the decoy password and codeword). Every stick file has
two slots of equal size, also without a decoy, so the file does not show
whether a second database exists. Your own database keeps the decoy in step:
the same accounts and settings, and every container of your data recorded
in the decoy as its **reserve**: decoy containers that MistARCs never
removes on its own. Under the decoy password every command behaves as
usual and says what it does: `orphans` finds nothing foreign, `defrag` packs
only the decoy's own containers, uploads add to the reserve instead of
replacing it. What it cannot hide: somebody who makes you delete under the
decoy password deletes your data with it, and somebody with several copies
of the stick file over time can see that a decoy session changes only one
half. For scripts: `MISTARCS_DECOY_PASSWORD`, `MISTARCS_DECOY_CODEWORD`.

**Settings in the stick file.** The settings privacy mode needs lie in the
encrypted stick file, not in `config.toml` where they would be plain text and
name your accounts: `[db] nodes / n / k`, `[defaults]` (n, k, nodes,
segment_size, max_ram, probe_min_segments, slow_factor) and `[proxy]`.

```text
mistarcs db config db.nodes=aws,gd,od,s3,mail db.n=5 db.k=3
mistarcs db config proxy.tor=true         # an empty value removes a key
mistarcs db config --import               # take them from config.toml, then delete them there
```

Only the mode and the second factor stay outside: the second factor must be
known before the stick file can be opened. In Tails even that is not needed
with a codeword: privacy is the default mode there, Tor is used without a
`[proxy]` section, and no `config.toml` is required at all. The stick file's
settings win over `config.toml`; when `config.toml` still holds some of them,
MistARCs points to `db config --import`.

- **Your choice: stick or storages.** `db new` puts both side by side and
  asks, without a default (`--keep stick|storages` in scripts); the choice is
  kept in the stick file (`db.keep`) and `db status` shows it:
  - **stick:** the database stays only on the stick, the only copy. Without
    the stick, the master password and the second factor nobody can restore
    the files, not even you: a dead man's switch. A second stick (`db copy`)
    is the only way back.
  - **storages:** between sessions it lies on your storages, encrypted like
    your files; your accounts, the password and the second factor restore
    everything without the stick. Work on the stick, `db store` when you
    finish, `db fetch` next time (both remind you).
  `db store` and `db fetch` change it any time.
- **Safe writes:** the new version goes to `<file>.new`, the old one becomes
  `<file>.prev`, the new one takes its place and is read back; then
  `<file>.prev` is overwritten with random bytes and deleted, so no older
  version (with the keys of files removed meanwhile) stays behind. A write
  that was interrupted is recovered at the next start. On flash memory
  overwriting is best effort; what may remain is encrypted.
- **A lost node file is no loss** while the database is stored on the
  storages: the database carries all nodes and the settings. Create the
  accounts that hold it again (same names and the same bucket, `root`, folder
  or endpoint; enough to read it), tell MistARCs where it lies (`db config
  db.nodes=...`), then `db fetch` restores the other accounts and the
  settings (a value set on the new stick wins). An account that points
  elsewhere than the database expects is named.
- `db store` and `db fetch` take as long as the database is large, once.
  While the database is stored, password and second factor find it as before.
- `db push` and `db pull` are refused there; `db factor` seals the stick file
  with the new factor (the database must be on the stick).
- Without a node file (nodes typed into the shell) privacy mode works with the
  wandering database as before.

## Manifest files (restore without catalog)

A manifest file holds everything needed to restore one file: the nodes (alias,
kind, fingerprint of the non-secret connection options) and the fragment list
with checksums and the data key. It is always encrypted:

- **vault mode** (default): needs `vault.json` and the master password
- **own password** (`--password` / `--manifest-password`): needs nothing but the
  manifest file and its password, e.g. to hand a single file to someone else

```powershell
mistarcs put report.pdf /work/report.pdf --manifest-out report.mam           # catalog + manifest
mistarcs put src.zip /x/src.zip --manifest-out src.mam --manifest-password --no-catalog
mistarcs export /work/report.pdf -o report.mam [--password]
mistarcs export --all -o manifests/ --password                                 # every file: manifests/<path>.mam
mistarcs export --all /work -o manifests/ --password                           # only below /work
mistarcs get --manifest src.mam -o src.zip                                     # no catalog needed
mistarcs import src.mam --as /x/src.zip                                        # add to catalog
```

`export --all` asks for the password once and mirrors the virtual paths
(`/work/report.pdf` -> `manifests/work/report.pdf.mam`); in remote mode
(`--remote`) it exports from the wandering database. Manifest files with their
own password are the way back to a file when the database is out of reach
(lost second factor, damaged nodes): `get --manifest` needs nothing else.

Nodes are matched by kind and fingerprint, so renamed nodes are found again;
the credentials must be configured locally. Repairing or moving fragments of a
file still needs the vault (maintenance key).

## Wandering remote database (no local files needed)

The catalog and the master key live on the nodes themselves, found with
nothing but the **master password** and a **second factor**: a **codeword**
or a **YubiKey**.

- **Local mode (default): the mirror.** `init` asks for the second factor and
  keeps the locator (derived from password and second factor) in `db.key` in
  the home, sealed with a key of the vault, so changes need no second factor.
  After every change the database is written to the storages, as soon as
  storages at four providers are there (`[db] nodes`: default every node that
  can list its objects). `db.key` remembers the generation this computer
  wrote; a newer one from another computer is not overwritten: `db pull
  --merge`, then `db push`. `[db] mirror = false` keeps it on this computer
  only. A home from before the mirror gets it with one `db push`.
- **A new computer:** `init --restore` (master password, second factor), add
  the accounts, `db pull`. Until then nothing can be uploaded or written to the
  storages, so the provisional vault of the restore never overwrites your
  database; the accounts added meanwhile move into the restored vault.
- **Remote mode** (`[db] remote = true`) keeps no local vault or catalog at
  all; privacy mode works like that, or with the database on a stick.

```text
root = Argon2id(password, salt from codeword | YubiKey answer)
every write: random slot (1 of 1024) + random choice of the released nodes,
fragment names = UUIDv4 derived from (root, slot, index)
```

- Database fragments look exactly like data fragments (same format, random
  looking v4 UUID names, encrypted headers).
- Every write moves the database to a new slot and new nodes and deletes the
  old version, so an observer sees ordinary fragment churn, not one file that
  is rewritten again and again.
- To find it, the client lists the released nodes and computes all possible
  names locally. Leftovers of old versions (node unreachable during a move)
  are cleaned up on the next write.
- The order of the nodes does not matter, only which nodes are released.

```toml
[db]
nodes = ["alpha", "beta", "gamma", "delta", "epsilon"]   # must support listing
n = 4
k = 2
```

```powershell
mistarcs db push                 # write vault + catalog (asks for the codeword)
mistarcs db push --new           # remote / privacy mode: create a new, empty database
mistarcs db status               # find it and show where it is
mistarcs --remote ls             # remote mode: nothing but config.toml on this machine
mistarcs db pull [--merge]       # restore / merge vault.json and catalog locally
```

### Second factor: codeword or YubiKey

```powershell
mistarcs db yubikey status       # the key: OATH application and the two OTP slots
mistarcs db yubikey setup        # create the OATH entry "MistARCs" (HMAC-SHA256, touch required);
                                 # shows a backup secret once
mistarcs db factor yubikey       # move the database to password + YubiKey (touch each time it is opened)
mistarcs db factor codeword      # back to a codeword (asks for the new one); also changes the codeword
mistarcs db yubikey test         # check key and written-down backup secret against each other
mistarcs db yubikey restore      # program a replacement key from the backup secret
```

- Switching finds the database with the current factor, writes the same
  version with the new one, checks that it can be found, then deletes the old
  one; `[db] factor` in config.toml records the choice.
- What else opens with password + factor follows before the old version goes:
  the encrypted node file in remote mode (`--nodes-file`), and `db.key` in
  local mode, so the mirror writes with the new factor from then on. If that
  fails, the new copy is removed again and nothing changes.
- The challenge sent to the key is derived from the master password: a stolen
  key alone gives nothing, every password guess would need a touch.
- The backup secret (40 hex digits) replaces the key: when the key is missing
  MistARCs asks for it (or reads `MISTARCS_YUBIKEY_SECRET`). Without key and
  secret the database cannot be found; manifest files with their own password
  still restore single files.
- The YubiKey support is the official plugin `factor_yubikey.wasm` (next to
  the program, like the storage plugins); it reaches the key through the
  smart card service (CCID, no admin rights, no extra tools) and nothing
  else. Without the plugin neither the key nor its backup secret can be used.
- MistARCs uses its own entry in the OATH application (the
  one Yubico Authenticator shows TOTP codes from; it appears there as
  "MistARCs", do not delete it); the key blinks and waits for the touch. An
  existing entry is never overwritten; an OATH password is not supported yet.
- **Close Yubico Authenticator** while MistARCs uses the key: it holds the
  key exclusively while its window is open (MistARCs waits 10 seconds, then
  says so).
- `--slot 1|2` (setup, test, restore, factor) uses an empty OTP slot
  instead: HMAC-SHA1 **without touch**, because over the smart card interface
  a YubiKey refuses a touch-protected OTP slot at once (seen on firmware
  5.4.3). A slot in use is never overwritten.
- Works on Windows, macOS and Linux. On Linux MistARCs talks to the smart
  card service `pcscd` over its socket itself, so the static Tails build needs
  no library (Tails ships `pcscd` and the CCID driver). pcscd lets only the
  user of the active desktop session use the key: run MistARCs in a terminal
  on the desktop, not as root and not in a login over SSH. GnuPG's
  `scdaemon` can hold the key; MistARCs waits 10 seconds, then names it
  (`gpgconf --kill scdaemon` releases it). Tails refuses USB devices that
  are plugged in while the screen is locked: plug the key in with Tails
  unlocked.

### Unlock aid on a fixed PC: TPM

```powershell
mistarcs db unlock tpm           # seal the second factor with this PC's TPM (asks for it once, checks it)
mistarcs db unlock status
mistarcs db unlock off           # delete the TPM key and the sealed file
```

- On this PC the codeword (or the YubiKey's answer for your password) comes
  from the TPM: no prompt, no touch. **The master password is still asked
  for.** On any other PC, a live stick, or after a TPM reset, MistARCs asks
  for the second factor as before; the database itself does not change.
- The TPM keeps an RSA key that never leaves the chip; the second factor is
  encrypted with it into `<home>/unlock/unlock.sealed`, useless elsewhere.
- `db factor` seals the new factor automatically.
- Trade-off: whoever has this PC and the master password opens the database
  without the second factor (the TPM's key cannot be read out, but the seized
  PC itself can unseal). Use it on a PC you control; in **privacy mode** it is
  refused (and ignored if configured), and setting it up elsewhere shows a
  note that it is not available in the privacy edition.
- Security providers say what they are (`plugins list`): YubiKey = second
  factor, portable, allowed in privacy mode; TPM = unlock aid, this computer
  only, not in privacy mode.
- Plugin `factor_tpm` (native). Windows: Microsoft Platform Crypto Provider,
  no admin rights. Linux (Debian, Ubuntu, …): TPM 2.0 on `/dev/tpmrm0`; your
  user needs access to it, usually by the group `tss`
  (`sudo usermod -aG tss $USER`, then log in again). Not in the static Tails
  build (no native plugins there; a live system has no fixed TPM anyway).

**Single-user mode allows one device at a time.** Two things keep a second
client from writing at the same time:

- **In-use marker:** a command that writes the database (remote and privacy
  mode: `put`, `rm`, `mv`, `repair`, …; `db push` and `db factor` in every
  mode) first marks it as in use and removes the marker at its end; while it
  runs, the marker is renewed every 30 s. The marker is one more
  random-looking object on the database's nodes, its name derived from the
  password and the second factor like the database's own, its content
  encrypted (a random session id and times). Reading (`ls`, `get`, `health`)
  sets none. A second client that finds a fresh marker does not write: it
  says since when the database is in use. A marker expires 2 minutes after
  its last renewal, so a crash or a lost connection locks nobody out for
  longer; on a terminal the client offers to take it over at once (only if
  no other device writes), in scripts `--take-over` does that.
- **Generation check:** right before every database write the client
  searches the database again; if another device wrote in the meantime, the
  command is refused and nothing is overwritten. A refused `put` removes the
  fragments it just uploaded; `rm` records the removal before deleting
  fragments.

In remote mode every change moves the database. A local catalog remembers
which database generation it is based on; `db push` refuses to overwrite a
newer remote version (run `db pull --merge` first). Merging adds entries that
only exist remotely; deletions are not merged yet. The codeword can be given in
`MISTARCS_CODEWORD` for scripts (the new one for `db factor codeword` in
`MISTARCS_NEW_CODEWORD`).

## Placement and jurisdictions

Set `jurisdiction = "XX"` (company seat of the provider) for every node.
When `put` gets no `--nodes`, `n` nodes are chosen (`[defaults] n`) so that no
jurisdiction holds `k` or more fragments of a file, then by measured speed.
Explicit node lists are checked and produce a warning if one jurisdiction could
restore the file alone. The database uses the same rule with random choice.

If `jurisdiction` is unset, it is guessed **offline** from the node's region or
host (S3 region, a data-centre token like `fra1`, or a country-code domain like
`.de`) — never by a network lookup, which would reveal your hosts. A guess is
only a hint: it shows as `DE?` in `node list` and `node add` prints it, so you
can set `jurisdiction=` to confirm. Generic hosts (`.com`, `.io`, …) stay
unknown.

### Choosing storages: four storages in four legal areas

MistARCs does not force a choice of jurisdictions, but the protection against
one authority or one provider getting at enough fragments depends on it. Our
recommendation:

- **Use at least four storages in four different legal areas.** With `k`
  fragments needed to restore, no legal area should hold `k` or more of them.
  Placement already spreads as evenly as it can and warns when one area could
  restore a file alone; the arithmetic sets the limit: with `z` legal areas a
  warning can only be avoided while `n <= z x (k - 1)` (3 areas: `n=5 k=3`
  works, `n=4 k=2` does not). The same holds for the database (`[db] n` and
  `k`).
- **The company's seat counts more than the data centre.** A provider is
  bound by the law of the country it is based in, wherever it keeps the data;
  a US company with a data centre in Frankfurt is, in our assessment, still a
  US company (see the US CLOUD Act). Set `jurisdiction=` to the seat of the
  company, not to the location of the data.
- **Some countries form one legal area in practice.** MistARCs compares
  country codes only. Our assessment, not legal advice:
  - **EU / EEA:** member states share instruments such as the European
    Investigation Order, so Germany and Sweden are hardly two separate areas;
    Norway, Iceland and Liechtenstein (EEA) are close to them.
  - **Five Eyes:** the USA, the United Kingdom, Canada, Australia and New
    Zealand work together closely on intelligence; treat them as one area
    when the threat is a state.
  - Further alliances and mutual legal assistance treaties tie other
    countries together; spreading over continents and political blocs is
    safer than spreading over neighbours.
- **Use dedicated accounts** (see "Storage accounts" below) and know their quotas.

A non-binding list of providers in different legal areas, with sources and
the date they were checked, is in [docs/PROVIDERS.md](docs/PROVIDERS.md).
Providers without a plugin yet can be added: see "Plugins".

### Filling storages evenly

With `settings placement.balance on` (the default) an upload prefers the
storages that are emptiest in percent, so a small and a large storage fill up
at the same pace instead of the small one running full first. Jurisdictions and
sites still come first; between storages that are equally full (same percent)
the faster one wins. A storage whose fill is unknown (no quota, or S3 without
`size`) comes after those with a known fill. With weighted placement (`put
--shards`) an emptier storage gets a bigger share.

Balancing needs a choice: it only acts when a file goes to fewer storages than
there are (`[defaults] n` smaller than the number of storages, or `--shards`).
With one fragment per storage on every storage, each gets the same amount and
the fill levels follow their sizes. `settings placement.balance off` goes back
to choosing by speed only.

### Sites (failure domains)

Storages on the same server or at the same provider fail together: an S3
bucket, an SMB share and a mailbox on one machine are three nodes but one
risk. Give them the same `site` (e.g. `site = "server-1"` on each node).
Placement then spreads a file over sites first, and `put` warns when one site
holds more than `n - k` fragments, i.e. when losing that one site would lose
the file (add storages elsewhere or lower `k`). Weighted placement
(`--shards`) never puts more than `n - k` fragments on one site. Nodes without
`site` count as a site of their own.

### Weighted placement

By default each node holds one fragment. With `put --shards N` you can create
more fragments than you have nodes, and stronger nodes take several. The share a
node gets is its `weight` (set `weight = 3` on the node, or leave it off to use
measured speed, else 1). Two limits are kept: no node or jurisdiction may hold
more than `n - k` fragments (losing it must still leave `k`, enforced), and the
placement stays below `k` per node and jurisdiction where it can, warning if a
node ends up able to restore the file alone. Example: `put big.bin --nodes
fast,b,c,d --shards 7 -k 4` makes 7 fragments, with the faster nodes holding
two each and any 4 enough to restore.

## Plugins

Storage connectors, and security providers for the database's second factor
(`factor_yubikey`), come as **plugin files**:

- **Official plugins** are installed with MistARCs (next to the binary, or in
  `/usr/lib/mistarcs/plugins` from the apt packages) and load automatically.
- **Your own plugins** go into your plugin folder (`plugins` in the MistARCs
  home, `[plugins] dir`, or `MISTARCS_PLUGINS_DIR`). Activate one once; you get
  a note that it is not official and that you use it at your own risk.

```text
mistarcs plugins list                          # official and own plugins, state, kind
mistarcs plugins activate ./storage_mine.wasm  # copies it into your folder and activates it
mistarcs plugins deactivate storage_mine.dll
mistarcs node add disk1 --kind local --opt path=D:/mistarcs/disk1
```

- An inactive plugin file is never loaded (loading a native library already
  runs its code). A native plugin runs with the full rights of MistARCs.
- Plugins do all I/O through the host: network connections go through the
  transport layer (direct or SOCKS/Tor, per-node isolation), TLS is done by the
  host, files only inside the node's `path`. A plugin may use only what its
  manifest declares.
- Plugins come as **native libraries** or as **WASM** (`.wasm`, the same source
  built for `wasm32-unknown-unknown`). A WASM plugin runs **sandboxed**: it has
  no access of its own to files, network or clock, only to what MistARCs
  offers it; one `.wasm` file runs on every platform.
- The **static Linux build** (Tails) contains no native loader and uses the
  `.wasm` plugins; in **privacy mode** a WASM plugin wins over a native one of
  the same kind. CI uploads the static binary together with `plugins/*.wasm`.
- All connectors are plugins: `local`, `ftp` (also FTPS), `webdav`, `s3`,
  `sftp`, `smb`, `onedrive`, `gdrive`, `dropbox`, `imap`, `telegram`
  (`plugins/storage-*`; the SFTP plugin's WASM build is `wasm32-wasip1`, the
  others are `wasm32-unknown-unknown`). Without plugins the program can store
  nothing. `plugins/storage-local` is the smallest one and a template for your
  own; the SDK is `crates/plugin-sdk`.
- **Deleting many objects:** a plugin may override `delete_many` (reached
  through the `call` operation `delete_many`) and declare `batch_delete` in its
  manifest; `imap`, `gdrive` and `onedrive` do. Without it MistARCs deletes one
  by one, so older plugins keep working.
- **Hints:** a plugin that declares `hints` returns, besides the locator, a
  hint from storing an object (Google Drive: the file id; OneDrive: the item
  id, which deleting for good needs). The catalog keeps it
  next to the locator and hands it back when the fragment is read, checked or
  deleted, so the plugin needs no lookup by name; fragments without a hint are
  looked up as before. Reached through the `call` operations `put_hinted`,
  `get_hinted`, `exists_hinted`, `delete_hinted`; the database itself is always
  found by name.
- **Space:** a plugin may override `quota` (reached through the `call`
  operation `quota`, answered as JSON) and report total, used and free bytes,
  as far as the service says. Google Drive (`about.storageQuota`; nothing for a
  shared drive), OneDrive (drive quota), Dropbox (`users/get_space_usage`),
  IMAP (`GETQUOTAROOT`, if the server offers QUOTA), WebDAV (RFC 4331), SMB
  (volume size of the share) and SFTP (`statvfs@openssh.com`) do. Telegram
  reports no limit (`unlimited`); S3 reports no limit but adds up the objects
  under its prefix (at most every 5 minutes); FTP reports nothing (its `size`
  and the catalog give the space). For a storage in a granted directory
  (`local`) the host answers with the drive's space. Older plugins report
  nothing.
- **Overhead:** a plugin whose objects take more space than their bytes may
  override `overhead` (the `call` operation `overhead`, JSON `ratio` and
  `per_object`): an object of n bytes takes about `n * ratio + per_object`.
  MistARCs counts a storage's `size` with it. `imap` reports base64 in mails
  (ratio 1.37, 1 KiB per mail); older plugins and all others: the object's
  own size.

## Tor / SOCKS5 proxy

All network connections run through a SOCKS5 proxy such as Tor, with
per-node stream isolation (a separate Tor circuit per node, so no single exit
node sees all connections):

```toml
[proxy]
tor = true              # = socks5 = "127.0.0.1:9050"
stream_isolation = true
```

- Plugins have no network access of their own: every TCP, TLS and HTTP
  connection is made by the program's transport layer, which applies the
  proxy and its TLS policy. That covers every connector, FTP included.
- A plugin that declares UDP is refused while a proxy is set (UDP cannot go
  through SOCKS).
- In privacy mode WASM plugins are preferred: they cannot reach the network
  except through the program, not even by mistake.

The hostname is resolved by the proxy (`socks5h`), so there is no local DNS
leak. With a proxy configured there is no silent fallback: if the proxy is
down, routed nodes fail instead of connecting directly.

In **Tails** all traffic goes through Tor anyway (Tails routes it at network
level), but only Tor's SOCKS port gives per-node stream isolation. MistARCs
recognises Tails (`ID=tails` in `/etc/os-release`) and uses Tor's SOCKS port
there without a `[proxy]` section; `tor = false` switches it off (it says
that the storages then share circuits).

Tails lets only its desktop user `amnesia` reach Tor's SOCKS port; its
firewall refuses root. Run MistARCs as amnesia: as root every storage fails
with "proxy unreachable", and MistARCs warns about it at the start.

SFTP verifies the server's host key (`host_key = "SHA256:…"`), which matters
over Tor where a malicious exit node could impersonate the server;
`host_key = "any"` disables this for a trusted local server.

TLS connections (WebDAV, S3, IMAP, FTPS and the cloud APIs) trust what the
system trust store trusts: publicly valid certificate chains. A server of your
own (a NAS, your own Nextcloud or mail server) needs a publicly valid
certificate — Let's Encrypt is free — or your own CA added to the system trust
store. A refused certificate fails with the reason in plain words: not from a
publicly trusted authority, issued for another name, or expired. (Tails forgets
a CA added to its trust store at every restart.)

> Live status: SFTP over Tor to an onion service, including a data round-trip,
> was tested in Tails 7.19.1 (see `SpareFiles/wsl-testlab/README.md`).

## Download scheduler

Downloads aim for maximum total throughput, not equal load:

- Every node works independently with as many parallel streams as it accepts
  (`max_concurrency`). A segment is finished as soon as **any k** of its
  fragments arrived; requests still running for it are cancelled.
- **Speed test:** files with at least `probe_min_segments` segments (default 10)
  fetch the first segment from all nodes to measure them.
- **Economy mode:** afterwards only k fragments per segment are requested.
  Nodes that are `slow_factor` (default 3) times slower than needed, measured
  as speed x streams, are skipped while enough fast nodes are available.
- **Hedging:** a request near the write position that takes far longer than
  expected is backed up by a request to another node.
- **Speed chart:** measurements are kept in `speed.json` and used for the next
  download (`mistarcs node speed`). A request cancelled before it finished
  counts as an upper bound of that node's speed.
- **RAM window:** fast nodes may run ahead only as far as unwritten segments fit
  into `max_ram` (default: half of the free memory); uploads keep encoded
  segments for slower storages within the same limit.

Node options for every kind: `max_concurrency` (parallel streams),
`max_file_size` (largest object MistARCs stores there, e.g. `20MB`; at least
`128KB`; the smaller of it and the storage's own limit counts, and the
smallest value among a file's nodes sets the fragment size of that file) and
`throttle_kbps` (artificial bandwidth limit for tests and demos).

## Storage accounts (`mistarcs account`)

```bash
mistarcs account add gdrive        # or onedrive, dropbox, imap, smb, s3, sftp, telegram, ...
mistarcs account list
mistarcs account test <name>
mistarcs account reauth <name>     # OAuth: sign in again (revoked or expired access)
mistarcs account set <name> size=50G jurisdiction=SE   # change options; size= removes one
mistarcs plugins info <kind>       # all options of a plugin (also those not asked for) and of every node
mistarcs account remove <name>     # the node and its secrets
```

Before it asks anything, the assistant recommends an account used only for
MistARCs and asks you to know its quota (entered as `size`); in privacy mode it
adds a note for accounts in daily or decoy use (see "Before adding storage"
above).

The assistant follows the plugin's manifest: it asks for the options a user
has to give (secret ones hidden, defaults in brackets; tuning options are left
out and can be given with `--opt`), signs in the way the plugin describes,
asks whether the fragments should be stored as videos, tests the node (write,
read, delete a small object) and only then saves it. A failed test saves
nothing.

- **Changing an account:** `account set` changes options of an existing
  account, e.g. its `size`, `jurisdiction`, `site`, `weight` or a password
  (secret values go into the vault). `option=` removes one. Options that say
  where the fragments lie (bucket, host, path, root …) cannot be changed: the
  stored fragments would not be found any more; add a new account and move
  the fragments there instead.
- **Deleting at Google Drive and OneDrive:** fragments MistARCs deletes are
  gone for good (`delete = permanent`, the default): Drive `files.delete`,
  OneDrive `permanentDelete`. MistARCs keeps its own trash (`settings trash`),
  so a second one at the provider would only hold space and count against the
  quota. `account set <name> delete=trash` moves them to the provider's trash
  instead (Drive empties it after 30 days). Fragments stored before this
  version are found by path at OneDrive. What already lies in a provider's
  trash has to be emptied there by hand.
- **Sign-in without a browser on this machine:** Google Drive and OneDrive use
  the device code: the assistant shows an address and a code; open it on any
  device (phone, another computer) and sign in there. Dropbox shows a code
  after the sign-in, which you paste into the terminal.
- **OneDrive** signs in with the MistARCs app registration at Microsoft
  (shipped in the plugin): personal accounts (live.com, outlook.com, hotmail)
  and work accounts; a company may have to allow the app first (admin
  consent). Your own app: `--opt client_id=<id>`.
- For Google Drive and Dropbox **your own OAuth app** is needed for now
  (official MistARCs apps are planned); the assistant says where to register one:
  Google: an OAuth client of type "TVs and Limited Input devices" with the
  Drive API enabled (client ID + secret); Microsoft: an app registration for
  personal accounts with public client flows allowed and `Files.ReadWrite`
  (client ID only); Dropbox: an app with `files.content.read/write` (app key +
  secret). [check the consoles' current wording before publishing]
- **Amazon S3 (AWS):**

  ```bash
  mistarcs account add s3 --name aws
  ```

  Leave `endpoint` empty (that means AWS), give the `region` (e.g.
  `eu-north-1`), the full bucket name and a `size`. With AWS the plugin puts
  the bucket in the host name (`<bucket>.s3.<region>.amazonaws.com`), as AWS
  wants it; it has announced that it will switch off the other form (bucket in
  the path). With an own `endpoint` (MinIO and other S3-compatible servers) the
  bucket goes in the path, as they usually need it. `--opt
  enable_virtual_host_style=true|false` overrides either; a bucket name with
  dots stays in the path at AWS (it would not match the TLS certificate). In the AWS
  console: a general purpose bucket ("Allzweck"; directory buckets of S3
  Express One Zone do not work), versioning off (old versions would keep
  deleted fragments and their cost), public access blocked; then an IAM user
  that may only use this bucket, with an access key for MistARCs:

  ```json
  {
    "Version": "2012-10-17",
    "Statement": [
      { "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::BUCKET-NAME" },
      { "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "Resource": "arn:aws:s3:::BUCKET-NAME/*" }
    ]
  }
  ```
- **Where the secrets go:** `<home>/secrets.vault`, encrypted with a key
  derived from the vault's master key (XChaCha20-Poly1305). The node itself
  (in the encrypted `nodes.vault`) holds only references such as
  `refresh_token = "vault:gd/refresh_token"`; they are resolved when a node is
  opened (master password needed, as for every data command).
- Not in remote mode yet (`--remote` keeps no local files): use `ask:` or
  `env:` there.
- **No secrets in plain text.** Options a plugin marks as secret (passwords,
  keys, tokens) are never stored as they are: `node add` and `account add`
  keep a value given with `--opt` in `secrets.vault` and write only the
  `vault:` reference; in remote mode such a value is refused and `ask` or
  `env:` is asked for instead. `ask`, `ask:Label`, `env:VARIABLE` and `vault:`
  stay as they are.
- **Secrets in an env file:** `mistarcs account secure` finds `env:` values
  whose variables come from the env file (not from the environment) and, in
  remote mode, plain values in `config.toml`; it moves them into the vault,
  points the node at them and removes the variables nothing uses any more
  from the env file (a file with only comments left is deleted). Until then
  every run warns once which nodes are affected.
- IMAP: `tls = starttls` or `tls = none` for servers on port 143; `none`
  sends the password unencrypted and belongs only on networks you trust.
- **IMAP with OAuth (Outlook.com, Hotmail, Microsoft 365):** these mailboxes
  no longer take passwords or app passwords for IMAP. The assistant offers the
  provider `outlook`: it sets the server (`outlook.office365.com`, port 993),
  asks only for the mail address and signs in with the device code through
  the MistARCs app registration (scope `IMAP.AccessAsUser.All`). The plugin
  signs in with SASL XOAUTH2 and renews the access token itself before it
  expires, and once more when the server refuses it. In a company the app may
  need admin consent, and IMAP must be enabled for the mailbox. Without the
  assistant: `--opt auth=xoauth2 --opt refresh_token=... --opt client_id=...`
  (`token_url` and `scope` default to Microsoft's; another service needs its
  own). `account reauth <name>` signs in again.
- SMB: asks for server, share, user and password; the fragments go into the
  folder `root` (default `mistarcs`) of the share. SMB 3.1.1 only (Windows
  10 / Server 2016, Samba 4.3 and newer). Requests are signed; SMB
  encryption is off by default, because the fragments are encrypted before
  they leave the computer. Shares that demand encryption get it;
  `encrypt = auto` encrypts whenever the server offers it (also hides the
  folder names), `required` refuses servers that cannot.

## Signing in to cloud services (`mistarcs oauth`)

Without the assistant: Google Drive, OneDrive and Dropbox nodes need a refresh
token. `mistarcs oauth` gets it once and keeps it encrypted in the vault
(`secrets.vault`, as `oauth/<VARIABLE>`); the token is never shown. Only with
`--env-file <file>` does it go into that env file instead, in plain text.
mistarcs loads `<home>/secrets.env` at start (`--env-file` /
`MISTARCS_ENV_FILE` for another one), so node options can refer to it with
`env:` (the real environment wins).

```bash
mistarcs oauth google   --client-id <id>   # asks for the client secret; device code (--browser: sign-in here, redirect to 127.0.0.1)
mistarcs oauth onedrive --client-id <id>   # device code: open the page, enter the code (no secret)
mistarcs oauth dropbox  --client-id <key>  # asks for the app secret; paste the code Dropbox shows
```

It prints the matching `node add` command, e.g.
`--opt client_id=<id> --opt client_secret=vault:oauth/MISTARCS_GDRIVE_CLIENT_SECRET
--opt refresh_token=vault:oauth/MISTARCS_GDRIVE_REFRESH_TOKEN`. Simpler:
`mistarcs account add gdrive` signs in and adds the node in one step.

- You need your own app registration: Google: an OAuth client of type
  "TVs and Limited Input devices" (with `--browser`: "desktop app") with the
  Drive API enabled; Microsoft: an app registration
  for personal accounts with public client flows allowed and the permissions
  `Files.ReadWrite` and `offline_access`; Dropbox: an app (app key + secret).
- Google asks only for the files MistARCs creates (`drive.file`) unless
  `--full-access` is given.
- The requests go through the configured proxy (Tor) like everything else.
  `--no-browser` only prints the address (e.g. for Tor Browser).
- With `--env-file` the tokens lie in plain text in that file (owner-only on
  Unix); `mistarcs account secure` moves them into the vault later.
  `--prefix` gives a second account its own names.

## Transform: fragments as videos (experimental)

With the node option `transform = "video"` every fragment goes to that node
as a video with sound, `<key>.avi`: Motion-JPEG frames in which every DCT
coefficient is a byte of the (already encrypted) fragment, colourful noise to
the eye, plus a sound track of modem tones that carries data too. Storage
sees an ordinary video file (`video/x-msvideo`) instead of binary data.

```bash
mistarcs node add tg --kind telegram --opt token=env:MISTARCS_TG_TOKEN --opt chat_id=-100123 --opt transform=video
```

- For storage that keeps files unchanged: cloud drives, object storage,
  messengers that store documents as they are. Not for media platforms that
  re-encode videos (that destroys the data).
- About 1.6 times the size of the fragment; encoding and decoding run at
  hundreds of MiB/s (all cores), about 80 MiB/s on one core.
- Every node reads transformed fragments automatically, so the option can be
  switched on or off at any time; fragments stored before stay readable.
- A disguise against a quick look (file lists, previews, type filters), not
  against analysis: noise is not a natural video.
- Code: `crates/transform`; test tool `tools/mistarcs-transform`
  (file -> video -> file with MD5).

## Choosing k and n

`n` is the number of nodes a file is spread across, `k` the number needed to read it.
`n - k` nodes may fail at the same time. Storage overhead is `n / k`.

| k of n | tolerated failures | storage |
|--------|--------------------|---------|
| 3 of 4 | 1 | 1.33x |
| 2 of 4 | 2 | 2x    |
| 4 of 6 | 2 | 1.5x  |

Default: `k` = half of the nodes (rounded up).

## Fragment format

Each fragment is self-describing (172 byte encrypted header + payload, see
`crates/core/src/format.rs`): file id, segment and shard position, k/n,
lengths, a BLAKE3 checksum and the file's data key (wrapped with the content
key), all encrypted with the header key. This allows recovery without the local catalog in a later version.

## License

AGPL-3.0-or-later, see [LICENSE](LICENSE).
