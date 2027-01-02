# MistARCs — concepts & backlog

Reconciliation of everything discussed so far. **Done** = in the code today;
everything below "Not built yet" is an idea or a plan, grouped by theme, so
nothing falls through the cracks. Status: `planned` (agreed direction) or
`idea` (raised, not yet decided).

## Done (today)
- **Version 0.1.1** (2027-01-02): test version with everything since 0.1.0 (workers in every mode and faster transfers, database mirror and four providers, 2 MiB containers, `get -o -` through a worker, `db factor` reseals, remote mode without a database, TLS refusal reasons), built as the APT test package
- **Tails quick start** (`docs/tails-quickstart`): README section "Quick start in Tails": install from the APT repository, work as amnesia, a shell on the stick file, four providers, `db config db.nodes`, `db new` with the stick-or-storages choice, `db store` at the end. Open: Tails Persistent Storage ("Additional Software") with MistARCs untested
- **`get -o -` through a worker** (`feat/stdout-worker`): an output worker started with the program's standard output as its own (`mistarcs worker --stdout`, answers over its stderr) decrypts the segments in order in its locked arena and writes them out; the main process never holds the plaintext. Its hash pieces make up the file hash. Checked live: 200 MB to standard output byte-identical with and without workers, the output worker seen running
- **Remote mode without a database** (`fix/remote-without-db`): when the node file opens but the storages hold no database for this password and second factor yet, `unlock` (and so the shell's start) says so and how to create one (`db push --new`) instead of failing, and `node list` lists the storages (space, provider) with nothing stored; a stick without a database is listed the same way
- **`db factor` reseals what depends on the factor** (`fix/db-factor-reseal`): the encrypted node file of remote mode (`--nodes-file`) and the mirror's `db.key` in local mode follow the new factor before the old database version is deleted; if that fails, the new copy is deleted again. Checked live in both modes: the new codeword opens the node file and restores the database on another computer, the old one is refused
- **Faster worker transfers** (`perf/worker-transfer`): downloads decode several segments side by side (before, one at a time, with or without workers); uploads start the next segments in the workers ahead; the plan is read in parts by all workers; the file hash is merged from per-segment BLAKE3 pieces, so no second pass over a restored file; fragments go through shared memory instead of the pipes. 4 workers now: about 790 MiB/s up and 750 MiB/s down against RAM storage (was 433 / 243), without workers 640 / 800 (was 638 / 347); on Linux 1034 / 1109 with workers. Details in ARCHITECTURE.md ("Measured")
- **Workers in every mode** (`feat/workers-default`, decided 2027-01-01): file plaintext goes through the locked worker processes by default in every mode, not only in privacy mode (cores minus one, 2 to 4; `defaults.workers = 0` switches them off, e.g. for a fast local network). The speed they cost (about 420 / 240 MiB/s instead of 635 / 357) is far above internet connections. Server editions (Team/Enterprise) may need more workers or their own default, decided when they are built
- **Plain reason for a refused TLS certificate** (`feat/tls-error-hint`, decided 2027-01-01): a server certificate that is self-signed or from a private CA, issued for another name, or expired fails with that reason and what to do (a publicly valid chain, e.g. Let's Encrypt, or the own CA in the system trust store); MistARCs keeps trusting only the system trust store
- **Database mirrored on the storages, four providers** (`feat/db-mirror`, decided 2027-01-01): local mode writes the database (master key + catalog) to the storages after every change; `init` asks for the second factor (codeword or YubiKey) and keeps the locator sealed in `db.key`, so changes need no second factor; a newer generation from another computer is never overwritten. A new computer: `init --restore`, add the accounts, `db pull` (accounts stay local and are typed in again). Files are stored only with storages at four different providers (guessed offline from kind and host, `provider=` overrides; `node list` shows them). Privacy mode: `db new` asks, without a default, whether the database stays on the stick (dead man's switch) or on the storages between sessions (`db.keep`)
- Erasure coding (Reed-Solomon k-of-n), segmenting, self-healing `repair`, `move-fragments`
- Dynamic download scheduler: speed test, speed chart, hedging (k+1), RAM window, skip slow nodes
- Encryption: per-file XChaCha20-Poly1305; Argon2id vault; key slots; encrypted catalog; encrypted fragment headers; **maintenance key vs. content key split**
- Manifest files (catalog-free restore, vault or own password); `export --all` for every file at once (local or remote)
- Wandering hidden database (password + codeword or YubiKey, moves each write), single-writer check; `db factor` switches the second factor; in-use marker while a command writes (`feat/db-lock`: valid 2 min after its last renewal every 30 s, a second client refuses to write or takes over after a crash with a question or `--take-over`)
- Placement by jurisdiction + measured speed
- Connectors: local, s3, ftp, sftp, webdav, onedrive, gdrive, dropbox, imap, telegram
- Modes (privacy/single/team/enterprise) + system policy file; storage classes
- Tor / SOCKS5 for imap/sftp/telegram — live-tested in Tails 7.19.1: sftp to an onion service, data round-trip byte-identical
- Static Linux binary runs in Tails (tested in a VM)
- Storage space: every plugin reports total/used/free where the service says (`node list`, warning from 90 %); node option `size` (the space on the storage, overhead such as base64 in mails counted by MistARCs; required for S3 and FTP); `account set`; `settings space.unknown`; uploads balance by fill level (`settings placement.balance`) and hand a full storage's fragments to another one; IMAP stores fragments as mail text (Outlook.com: counts as mail, not as the 5 GB Microsoft storage, checked live)

## Not built yet

### Privacy mode: database on the stick (decided 2026-12-30)
- **Database on the stick, in one place at a time** — done (`feat/privacy-stick-db`; `db new`, `db store`, `db fetch`, `db status`, `db copy`; tested over Tor in Tails: `db fetch` of an older wandering database, uploads without any database traffic, `db store`), design in ARCHITECTURE.md ("Privacy mode: the database on the stick"): while working the database is in RAM and written to an encrypted stick file after every change; `db store` moves it to the storages once, `db fetch` back; the nodes travel inside the database, so a lost node file is rebuilt from the database; losing the stick while it holds the database is the intended dead man's switch. Reason: today every change rewrites the whole wandering database (measured ~1.5 KB per file + ~1.1 KB per 4 MiB segment, tens to hundreds of MB), unusable over Tor
- **Container size 2 MiB** — done (`feat/containers-2mib`): 2 MiB + 4 KiB (headroom for fragment headers, so power-of-two segments fit exactly); shrunk segments are rounded down to a power of two; old 4 MiB containers stay readable
- **Tree-shaped database** (copy-on-write objects per directory and per file manifest) — idea, only to make `db store` and remote mode cheaper

### Live-test findings (2026-12-30, Tails over Tor)
- **First database in privacy mode** — fixed (`fix/privacy-db-create`): `db push --new` creates an empty database; before, privacy mode could not create one at all. With a stick: `db new`
- **Empty S3 keys accepted** — fixed (`fix/s3-keys-required`)
- **Database write and one failing storage** — fixed (`fix/db-write-spare-node`): a refused fragment goes to another released storage
- **Half-empty containers on storages with one connection** — fixed (`fix/container-fill-single-stream`)
- **defrag silent and one storage after the other** — fixed (`fix/defrag-parallel-progress`)
- **Shell start without a database** — fixed with the stick (`feat/privacy-stick-db`): when the stick holds no database the shell starts unlocked and says `db fetch` / `db new`; remote mode with a node file since `fix/remote-without-db`
- **IMAP over an onion service is the bottleneck** — to do: one connection (~85 KiB/s); more connections or weighting by measured speed

### Network / Tor
- **OpenDAL connectors over our SOCKS proxy** — done, and since superseded (all connectors are plugins now, OpenDAL left the program) — for s3, webdav, onedrive, gdrive, dropbox: OpenDAL gets our own reqwest client with the SOCKS5 proxy (remote DNS, per-node stream isolation), no direct fallback when the proxy is down. Verified with a logging SOCKS server (one isolation tag per node) and with real Tor.
- **FTP over SOCKS** — done with the FTP plugin (`plugins/storage-ftp`, FTP + explicit FTPS over the host's TCP/TLS): goes through the proxy with per-node isolation, refused when the proxy is down. The built-in OpenDAL `ftp` (still direct, warned about) goes away once the plugin ships as an official package.

### Security & plausible deniability
- **Decoy vault** (second password → convincing fake DB) — built (`feat/decoy-vault`, design in ARCHITECTURE.md): offered at `db new`; two equal slots in every stick file; the real database keeps the decoy in step and records its own containers as the decoy's reserve (never removed on its own), so `orphans`, space and `defrag` in the decoy show nothing foreign; one code path, no simulated work
- **Chaff / filler fragments** so unreferenced fragments are the norm — done for privacy mode (`feat/chaff`, decoy containers, `settings containers.chaff`)
- **Padding / fixed fragment sizes / size tiers** (hide file sizes) — privacy mode: done with containers (uniform 4 MiB objects) and database fragments padded to the same size; standard mode keeps fragments per file
- **Secrets locked in RAM** — done (`feat/memory-protection`): privacy mode locks the whole process (`mlockall`) when `ulimit -l` allows the transfer buffers plus 512 MiB, else (and in the other modes) keys, master password, locator and the decrypted database one by one (`mlock` / `VirtualLock`); a note on systems that swap to disk with too small a limit; privacy mode turns core dumps off and (Linux) inspection by same-user processes (`PR_SET_DUMPABLE`)
- **Plaintext only in locked worker arenas** — done (`feat/worker-arenas`): privacy mode starts the program again as `mistarcs worker` (cores minus one, 2 to 4; `defaults.workers`, 0 = none; other modes off unless set, on in every mode since `feat/workers-default`), connected by pipes with a versioned length-prefixed protocol; each locks a 6 MiB arena (Windows: working set raised first) and plans, encrypts (in place) and erasure codes, decodes, decrypts into the arena and writes at the offset; the main process sees only ciphertext. A dead worker is replaced and the job repeated; without workers privacy mode carries on with a note. Measured on a 28-core machine against RAM storage (256 MiB, k=3 of 5): in-process 635 MiB/s up / 357 MiB/s down, 3–4 workers about 420 / 240 MiB/s, far above Tor and most connections. Open: a measurement on a 4–8 core computer and over Tor; the database text stays in the main process (locked); `get -o -` through an output worker since `feat/stdout-worker`
- **Upload-timing obfuscation** (spread uploads over time) — idea
- **Hardware key for the wandering database** — done: YubiKey OATH entry (HMAC-SHA256, touch) over CCID on Windows and macOS, OTP slot without touch as alternative, backup secret shown once; as the security provider plugin `factor_yubikey` (WASM or native, host API 1.4 smart cards); tested end to end with a YubiKey 5. Linux/Tails device access done (see below). Open: OATH password support
- **TPM unlock aid** — done: `db unlock tpm|off|status`, plugin `factor_tpm`, Windows (Platform Crypto Provider, tested on an Intel PTT TPM) and Linux (TPM 2.0 on `/dev/tpmrm0`, tested against swtpm), resealed on `db factor`, falls back to asking. Open: a test on Linux with a real or virtual (Hyper-V Gen2) TPM device
- **YubiKey on Linux and in the static Tails build** — built (`feat/linux-smartcard`): the host speaks pcscd's socket protocol itself (version 4.4 to 4.6; Tails 7.19.1 has pcscd 2.3.3 with protocol 4.5), so the static build needs no pcsc-lite; pcscd allows only the active desktop session (polkit), not root or SSH logins. Checked in Tails 7.19.1 with a YubiKey 5 (firmware 5.4.3): `db yubikey status` in the desktop terminal reads the OTP slots and the OATH entry through pcscd, and a challenge to the OATH entry with touch answers (35 bytes, status 9000, 3.2 s including the touch). Tails refuses USB devices plugged in while the screen is locked
- **OATH password on the YubiKey** — to do (required): VALIDATE with the key derived from the Authenticator password (PBKDF2-HMAC-SHA1 with the device salt), asked once per run
- **Privacy mode: no TPM unlock aid** — done: `db unlock tpm` refused, an `unlock = "tpm"` left in config.toml ignored (the seized PC itself could unseal the second factor; only the master password would remain)
- **More security providers** (plugins): PIV/OpenPGP smart cards, FIDO2 PRF, Windows Hello / Touch ID — idea

### Live-test findings (2026-12-28)
- **Official app registrations** — required: Microsoft done (MistARCs app in tenant extr3m.de, any Entra tenant + personal accounts, public client, client ID shipped in the OneDrive plugin). Open: publisher verification (Microsoft partner account, MPN ID) so users of other companies can consent; Google (Cloud project, out of "testing" with verification, client shipped) and Dropbox
- **Microsoft private vs. business** — required: one registration serves both, but the assistant/plugin should say which it is (consumers vs. organizations endpoint, admin consent hint for companies)
- **IMAP with OAuth (XOAUTH2)** — done (`feat/imap-xoauth2`): Outlook.com (and Microsoft 365) no longer accept passwords or app passwords for IMAP. The IMAP plugin signs in with SASL XOAUTH2 (with or without SASL-IR), renews the access token through the host's HTTP (before expiry and once when refused, rotated refresh tokens kept); the account assistant offers the provider `outlook` (new manifest field `providers`: presets for a generic plugin, with their own sign-in; `account reauth` follows the node's provider). Tested end to end against a stand-in IMAP server and token endpoint; live test 2026-12-30 with a real Outlook.com mailbox: device code sign-in, write/read/delete in 1.6 s, refresh token encrypted in the vault. Open: Gmail (needs the browser flow, `https://mail.google.com/`)
- **Which home, portable home** — done (live test: a new PowerShell window had no MISTARCS_HOME and said only "no vault at …"): the error names the home and where it came from (`--home`, MISTARCS_HOME, portable, default) and the ways out; a folder `home` next to the program is used on its own (`init --portable`); the shell shows its home
- **Clearer sign-in help** — the assistant's hints for Google/Microsoft too short (console address, app type, tenant requirement)
- **OneDrive app folder** (`Files.ReadWrite.AppFolder`, like Google's drive.file) — idea, least privilege
- Done right away: a new secret taken from an environment variable is announced; plugins start in ~50 ms (embedded manifest); `mistarcs shell`; node option `max_file_size` for every storage (host option); progress for check, repair, move and delete, segments repaired in parallel (repair after losing two cloud storages showed nothing for minutes); `health --quick` (one listing per storage instead of one request per fragment); deleting and checking with one queue per storage and batch deletion (`delete_many`, IMAP first); live table per storage during upload and download; uploads with one queue per storage and a work plan (no storage waits for another, encoded segments shared in RAM within `max_ram`, Windows write lock)
- **Containers in privacy mode** — step 1 done (`feat/containers`): `ContainerBackend` under the engine packs the fragments stored within 100 ms into one container per storage (4 MiB, padded with random bytes, smaller if `max_object_size` demands), locator `<container>@<offset>+<len>`, a store returns once its container is written; data keys only in the catalog (`keys_only_in_catalog`), so removing a file shreds it; a container is queued for deletion when no content refers to it; `health --quick` and `orphans` compare containers; the wandering database and node tests stay plain. Step 2 done (`feat/containers-fill`): a new file fills the fullest container it fits into (read, live pieces first, removed ones dropped, written under a new name, catalog relocated, old container queued); fill level per storage in `health`; `defrag [--node]` packs partly used containers in a random order, suggested after put/rm/trash empty/health when it saves at least 3 containers below 75 % fill. Step 3 done (`feat/containers-step3`): after `move-fragments` and `repair` the old fragments go through the deletion queue, a container once no fragment in the catalog lies in it any more (a partly moved container stays until its last piece is gone). Step 4: database fragments as large as containers in privacy mode (`feat/db-padding`: spaces inside the encrypted JSON fill every fragment to the container size, or less if a storage allows less; a database larger than that stays as it is). Step 4: mixed order (`feat/mixed-order`): in privacy mode an upload sends its segments in a random order (the same on every storage, so the encoded segments are still shared in RAM), and every container is written after a random wait of up to 250 ms. Step 4: decoy containers (`feat/chaff`): `settings containers.chaff PERCENT` (default 0) mixes random-byte containers into every upload at random places; the catalog knows them (space, `orphans`), the excess over that share of the containers is retired at random after an upload. Step 4 is done except: the in-use marker of the database is still a small object (renewed every 30 s). Decided: in privacy mode every stored segment is a full container (4 MiB, padded; smaller if a storage's `max_file_size` demands, but uniform per storage group) holding pieces of many files, each piece encrypted with its own file's key (deleting a file shreds its piece; manifests reveal nothing about neighbours). Small files are inserted into existing containers (read, add, write as new GUIDs, then delete the old; never overwritten in place; single-writer check as for the database); regular compaction mixes and fills containers; mixed upload order, optional chaff, database written in size classes. Standard mode stays as it is (fragments per file), traffic matters more there
- **Pack files** — later, optional: several fragments for one storage bundled into one object, only against API limits (containers already solve sizes and unlinkability); range reads; IMAP/Telegram whole-object reads
- **Hardware key / passkey** (FIDO2 hmac-secret / PRF) as an extra vault slot factor — planned (slot structure ready)
- **Shamir secret sharing** for recovery / splitting the master key among trusted people — idea
- **Printed recovery code** for the whole vault (not just a recovery passphrase slot) — idea

### Fast deletion (2026-12-28)
- **One queue per storage, batch deletion** — done (`feat/fast-delete`): all storages at once, each with its `streams`; fragments in batches of up to 100; `delete_many` in the SDK (a `call` operation, older plugins fall back to single deletes); IMAP deletes with one search per 50 names, one flag command and one EXPUNGE
- **Honest delete progress** — done (branch `fix/delete-progress`, with a live table per storage for `rm`): plugins declare real batch deletion in their manifest (`batch_delete`); only those get batches, all others delete one fragment at a time per stream as before, so the progress counts every fragment. Live test 2026-12-28: `rm` of 1235 fragments reached 741 (S3, SMB, IMAP done) in about 4 s, then seemed to stand still for about 30 s while Google Drive and OneDrive worked through packages of 62 one by one
- **Batch deletion in Google Drive and OneDrive** — done (branch `feat/cloud-batch-delete`; lab stand-ins with 15 ms each way, 115 fragments per storage: Google Drive 27 → 489 fragments/s and 353 → 16 round trips, OneDrive 41 → 509 fragments/s and 234 → 16 round trips); planned: Google Drive lists the folder once for all file ids (no search per fragment) and deletes with batch requests (up to 100 calls each); OneDrive with `$batch` (up to 20) [check each limit before building]; these two are now the bottleneck of `rm`
- **Batch deletion in more plugins** — later: S3 (DeleteObjects), Dropbox (delete_batch) [check each limit before building]
- **Hints (cloud file ids in the catalog)** — done (branch `feat/locator-hints`): `ShardInfo.hint`, `Backend::put_hinted/get_hinted/exists_hinted/delete_hinted`, manifest flag `hints`; Google Drive returns the file id and uses it (no lookup on upload, download, check, delete). Lab stand-in, 115 fragments: upload 119 → 4 lookups (6.0 → 3.6 s), download 61 → 5 lookups, delete without listing
- **Throttled batch parts** — later: Graph answers 429/503 per inner request with its own `retry-after`, Drive 403 `rateLimitExceeded`/`userRateLimitExceeded` or 429 per part; today such parts fall back to single deletes with the engine's short retries; better: collect them and send them again after the longest `retry-after` (or exponential backoff), as Microsoft and Google recommend. Graph also prefers traffic with an ISV User-Agent (`ISV|MistARCs|...`)
- **IMAP batch deletion on Outlook.com** — driver (IMAP plugin), with the driver live tests after the architecture: found by `node train` on 2026-12-30: the plugin's `delete_many` works for 4 objects but fails for 6 and more on Outlook.com, probably the nested `OR SUBJECT` search (one search per 50 names). The engine already deletes what a batch leaves one by one, so nothing is lost, only slower. To do: record Outlook's exact answer, then split the search into smaller groups (or match subjects from one header fetch) where the server refuses
- **Trash or permanent delete** — done: both plugins delete for good by default (Drive `files.delete`, OneDrive `permanentDelete` by the item id kept as hint); `delete = trash` keeps the provider's trash. Checked live (2026-12-30): personal OneDrive and Google Drive free the space at once, their trash stays empty
- **A subfolder per archive or set of fragments** — idea: deleting a whole folder is one request on Drive and OneDrive (Graph limit `totalAffectedItemCountExceeded` for very large folders), but fragments of many files share one folder today
- **Deletion queue in the database** — done (`feat/delete-queue`): `rm` records the fragments in the deletion queue (catalog and wandering database) before deleting; each fragment leaves it only after its storage confirmed the deletion, so an unreachable storage no longer leaves garbage behind; every `rm` works through the whole queue (down storages left out); `pending` shows it, `--run` deletes now, `--drop` forgets a storage that is gone; merging databases takes the other side's queue but never a fragment this side still uses; `orphans` leaves queued fragments out. Lab test: one storage refusing deletions, queue kept over two `rm`, emptied by the next `rm` once it answered
- **Background worker for the deletion queue** — done (`feat/background-delete`): in the shell (local mode) `rm` returns at once and a job deletes in the background; finished jobs go into the catalog before the next command; several jobs never share fragments; `exit` waits and records; outside the shell and in remote mode `rm` waits as before. Lab test: 24 fragments, prompt back after 0.1 s, one storage refusing: its fragments stay queued. Open: the trash using the same worker; remote mode (the catalog comes from the database for every command)
- **Dead storage** — done: a storage that does not answer is marked down in the database, reported once, left out by checks, downloads and uploads, asked again every 5 minutes; `repair` checks with one listing per storage; output grouped per storage
- **Orphaned objects** — done (`orphans [--delete]`): objects no catalog entry refers to; storages released for the wandering database only after the database itself was found
- **Sites (failure domains)** — done: node option `site`; placement spreads over sites and warns when one site holds more than `n - k` fragments
- **Separate upload/download connection limits** — done (`node train` keeps both; `--set-up`/`--set-down`)
- **Wandering database after the format change** — fixed: `read_version` still demanded format 1, so no database was found after `db push`
- **Learned connection limits** — done (`node train`, `crates/core/src/train.rs`, kept in the database settings; lab OneDrive stand-in: 1 → 16 connections, 1.2 → 16.5 MiB/s up); was planned as: `node train <name>` raises the parallel connections step by step until the provider throttles or throughput stops growing, and keeps the value in the catalog / database (no local speed.json); `streams` stays the upper limit set by the user

### Virtual file system (decided 2026-12-28)
- **Real directories** in the catalog — done (`crates/core/src/vfs.rs`, catalog and database format 2; navigation and commands in `WIndows/cli/src/commands/vfs.rs`; still to do: shell comfort, deduplication on `put`, trash) (empty ones too, with times and attributes); old catalogs converted on open (`/test/x` gives the directory `test`). The catalog splits into **entries** (name, directory, attribute, times) pointing to **content** (segments, keys, hash) with a reference count
- **Shell navigation like Linux:** prompt `mistarcs:/path>`, `cd` (relative, absolute, `.`, `..`, `../..`, `-`), `pwd`; every command takes paths relative to the current directory (outside the shell paths start at `/`)
- **`ls`** shows only the current directory (directories with `/`); `ls -l` with attribute, size, date (no owner, no x); `-R`, `-t`, `-S`, wildcards
- **Commands:** `md`/`mkdir [-p]`, `rd`/`rmdir`, `rm [-r] [-f]`, `cp` (new entry on the same content, no upload), `mv` (catalog only, directories too), `attr`, `tree`, `du`, `find`, relative `put`/`get` plus `lcd`/`lpwd`/`lls` for the local side
- **Attributes:** RW (default); **R** = read-only content (no overwrite; rename, move and delete allowed, delete asks like Linux, `-f` does not ask); **I** = immutable (no overwrite, move or delete, also not by `rm -rf /`: I files and the directories on their path stay, the result says how many were kept), optionally with an expiry date (afterwards the previous attribute applies again). The user can remove I at any time; asking for the master password again is the default, switchable. Directories pass their attribute to new files. Protection against mistakes, not against someone holding the master password (provider-side locks such as S3 Object Lock are a separate topic)
- **Settings in the database** (travel with it, apply in privacy mode, not switchable through config.toml): I needs the password, trash on/off and retention days
- **Trash** — done (`feat/trash`): optional setting (`settings trash on|off`, off by default; `trash.days N`, default 30, 0 = only by hand): `rm` moves to `/.trash/<id>/<name>`, `trash list/restore [--to]/empty [--expired]`, every `rm` deletes expired entries for good, `rm --purge` deletes at once; immutable files never land there; deleting for good goes through the deletion queue (in the shell in the background)
- **Copy-on-write:** an edit of original or copy uploads new content for that entry; the other keeps the old content; fragments go only when no entry refers to them; health/repair work per content. Same in privacy mode (the second entry exists only in the encrypted database)
- **Deduplication on `put`** (standard mode): same BLAKE3-256 hash and size gives only a new entry, no upload; only within one catalog (across users it would reveal who has a file; team edition only within a space sharing a key). Not in privacy mode
- **Versions** — later, standard mode only: content-defined chunking (variable segments up to 16 MiB, about 4 MiB on average; smallest storage limit applies), a new version uploads only changed segments, each version a complete segment list (no diff chains), old segments kept while referenced; needs one key per segment instead of per file (the catalog model is built for it now). Privacy mode: no deduplication, no diff, every change rewrites the file
- **Shell comfort** — done (`WIndows/cli/src/shell/complete.rs`, rustyline without file history): line editing, completion of commands, subcommands, options, virtual and local paths; history in RAM only, lines with secrets left out; the shell unlocks at its start (`unlock`/`lock`)
- **Code layout:** file system logic in its own core module (`vfs`); the CLI split into one source file per area (commands, shell, completion); the same principle for every other part of the code

### Integrity & resilience
- **Scan / scrubbing** — done (`scan`): resumable, budgeted (`--max-files`), least-recently-scanned first (`scan.json`, skipped in remote/privacy), optional `--repair`. (Per-fragment "last checked" and byte/time budgets still planned; currently file-level.)
- **Read repair** — done (`get --repair`): heals exactly the fragments a download found missing/corrupt, no re-check. Opportunistic (only what the read touched).
- **Resumable transfers**: resume a download/upload after a crash (currently `.part` + rollback only) — planned
- **Write quorum / background upload**: file counts as stored after k+1, the rest uploads in the background — idea
- **Automatic rebalancing** when a node is persistently slow/unreliable — idea
- **Versioning**: keep old fragment versions until no download needs them — idea

### Placement & performance
- **Weighted placement** — done (`put --shards N`): a node can hold several fragments by `weight` (or measured speed), capped at `n-k` per node and jurisdiction (durability, enforced) and kept below `k` where possible (independence, warned).
- **Provider scoring into placement**: feed failure rate into node choice — partially (speed/capacity now weights placement; failure rate not yet tracked)
- **Jurisdiction auto-detection** — done (offline): guessed from S3 region, data-centre host tokens and country-code TLDs; shown as a hint (`DE?`), manual `jurisdiction` still wins. (Offline geo-IP DB for bare IPs/unknown hosts still open.)
- **RAM-only assembly** on download (no plaintext `.part` on disk) + **encrypted fragment cache** — idea
- **Parity at scale** (Team/Enterprise): many clients read their k shards from the fastest providers for them, reconstructing the rest via parity → load spreads across providers automatically (this is the existing download scheduler) — done for a single client
- **Coordinated load balancing**: a central coordinator spreads clients across providers so the "fastest" one isn't overloaded by everyone (fairness / rate-limit aware) — idea (Enterprise scale)

### Credentials & config
- **`ask:` credentials** — done (prompt per run, hidden on a terminal, stdin when piped). Password-manager integration still open.
- **Credentials in the encrypted vault** instead of plaintext/`env:` in config.toml — done: `mistarcs account add` (assistant driven by the plugin manifest, device-code sign-in), `secrets.vault`, `vault:` references. Hardened (`feat/secrets-hardening`, after feedback on Reddit): `node add` and `account add` keep secret options given in plain text in the vault (refused without a vault); `mistarcs oauth` writes into the vault (plain env file only with `--env-file`); `account secure` moves existing plain-text secrets (config.toml values, `env:` variables from the env file) into the vault; a warning once per run while any are left. Open: remote mode (no local files there)
- **Encrypted node file** — done. Standard edition (`feat/node-file`): in local mode the nodes live only in `nodes.vault` (TOML sealed with the vault's secrets key), `config.toml` holds settings only; an old `[nodes]` section is refused. Privacy and remote mode (`feat/privacy-nodes`): `--nodes-file <file>` (e.g. on a USB stick), sealed with a key from the database locator (master password + second factor, Argon2id), so it opens before the database is found; held in RAM, written back only to that file; secrets inside the nodes; or nodes typed into the shell, RAM only, gone with `lock`/`exit`; privacy mode refuses to write nodes to the computer. Open: live test in Tails
- **Per-node TLS trust**: option for an explicit CA file or a pinned server certificate, for self-hosted servers and systems whose trust store can't be changed (Tails) — planned (today: system root store, verified in the lab)

### Compression (user-controlled)
- **Optional, user's choice**, done **in the Rust core** (e.g. zstd) per segment,
  *before* encryption — not via OS/NTFS compression (that only touches local disk,
  not the remote fragments, and isn't cross-platform).
- Surfaced in the virtual filesystem like Windows "compressed folders": mark a
  folder → files put there are compressed; per-file override.
- **Trade-off shown to the user:** more CPU time per file, and little/no gain on
  already-compressed data (media, archives); the client can auto-skip when a
  quick test shows no benefit.
- Note: compression-before-encryption can leak size/structure hints; low risk for
  whole-file storage, but keep it opt-in.

### Connectors not built
- **SMB** — done: `smb` plugin, SMB 3.1.1 client of its own (NTLMv2, AES-CMAC signing, AES-GCM encryption where demanded or chosen), no mount, runs as WASM and through Tor; user name + password as on Samba, NAS or a Hetzner Storage Box. Team edition, later: Kerberos sign-in / single sign-on with a company domain (AD)
- **NFS** — not planned as a plugin: AUTH_SYS trusts the client's claimed user id and nothing is encrypted without Kerberos or RPC-over-TLS; on a LAN, mount it and use `local`
- IPFS pinning, pCloud, MEGA, Yandex/Mail.ru, WebDAV-based (Koofr/kDrive/Box), CalDAV/CardDAV — idea
- Git providers (GitHub/GitLab/Codeberg), serverless KV/SQL, OCI registries, Matrix, Discord, Slack/Mattermost — idea
- Media/doc hosts (YouTube/PeerTube, SoundCloud/Internet Archive, Flickr/Imgur, Scribd) — idea (needs transformers; terms-of-use sensitive)

### Transformers (disguise) & plugin system
- **Transformers** (encode/decode chain): raw-bitmap, WAV/FLAC, base64, container-append (JPEG/MP4/PDF), LSB-stego, zero-width unicode, FSK audio, B/W macroblock video — **proof of concept** (`crates/transform`, test tool `tools/mistarcs-transform`): a video with sound (AVI): Motion-JPEG frames in which every DCT coefficient is a byte of data (colourful noise, 1.5 bytes per pixel), plus a sound track of multi-carrier modem tones that carries data too (decoy samples in between); ~1.6 x the data, ~245 MiB/s decoding on all cores, ~80 on one; for storage that keeps files unchanged (drives, messengers, object storage), not for media platforms that re-encode; node option `transform = "video"` (built in for now, a transformer plugin later)
- **Remote transformer / transform worker** (Standard edition): offload heavy transforms (e.g. video encoding) to a strong host. Same `encode/decode` interface, just executed remotely. The worker only ever sees **ciphertext** (transforms run after encryption), so it learns nothing about content; a **round-trip checksum** guards integrity; it still sees sizes/timing, so prefer self-hosted/trusted (over Tor if needed). Variants: *transform-as-a-service* (returns bytes, client stores) vs *transform-and-store worker* (does the final upload, returns a locator — saves bandwidth for big expansions like video). Not part of the Max-Security/Tails promise; N/A for Team/Enterprise (professional storage only). — idea
- **Video-container transform** (provider-agnostic — any of many video hosts): encode ciphertext fragments into a valid video file. Expansion-heavy and slow to read → not for everyday storage, but ideal as a **cold / hide tier**: place **only a recovery shard** there; the scheduler never reads it unless the real providers are gone, so the slow read is a disaster-only fallback and losing one host loses only parity. The stored videos are just encrypted bytes rendered as video — indistinguishable from encrypted/experimental footage. Trade-off: high-capacity-but-obvious (macroblock video) vs truly-hidden-low-capacity (stego in real footage) — user chooses per threat model. Experimental, Standard edition. — idea
- **Plugin system** — step 1 done (SDK, native loader, host API, example `folder` plugin; official plugins load automatically, own plugins after a one-time activation with a note; `plugins list/activate/deactivate`); FTP plugin done; WASM loader done (sandboxed, runs in the static/Tails build, preferred in privacy mode); every connector is a plugin now (local, ftp, webdav, s3, sftp, onedrive, gdrive, dropbox, imap, telegram; host API 1.1: HTTP + clock; 1.2: read with a time limit; a small WASI subset for the SSH library) and the program contains none, then remove the built-ins. Ideas: plugin submission + review into the official repo, one apt package per plugin, signed plugins / project CA, revocation. Design in [ARCHITECTURE.md](ARCHITECTURE.md): connectors and transformers as separate files next to the binary (install only what you use, build your own). Two loaders by file format: **WASM** (sandboxed; the only one in Tails / privacy mode, so Tor is enforced) and **native .dll/.so** (standard / team, full speed, policy can switch it off). One plugin SDK, one source, two build targets; plugins do I/O only through the host, whose transport layer is the only code with network access. First SDK-pure plugin: FTP (closes the FTP-over-Tor gap).
  - Note: the site says "open plugin API" — today that is a Rust trait, not a runtime plugin loader. Keep the wording honest until the loaders exist.

### Editions & central management (Team/Enterprise)

**Architecture decision (server-mediated):** one client codebase for all editions;
the edition only unlocks *more*. Standalone editions (Max Security, Standard)
talk to a local vault. Team/Enterprise talk to a **MistARCs server** (the same
core running in server mode) that holds the storage credentials and does the
encryption + erasure + distribution centrally.

- **Enterprise:** the heavy work runs on a **server / cluster**; end-user
  machines see a **virtual drive** (our VFS) — the files never actually live on
  the client, they stream on demand. Users never hold storage credentials.
  (Rejected: the old "only the DB is central, every client holds all storage
  creds" plan — a single compromised client could wipe the whole system.)
- **Team:** a **lightweight self-hosted server** holds config/creds + shared DB
  and serves the shared drive, so clients still never hold all storage creds.
- **Security model / mitigations:** RBAC per user & folder; the server mediates
  all writes and deletes (no direct provider access from clients); soft-delete +
  retention/versioning so a compromised client can't hard-delete; least-privilege
  provider tokens (no-delete where supported); audit log; creds only on the
  hardened server.
- **Crypto models:**
  - **Model A (server holds keys):** server encrypts/decrypts; can read plaintext.
    Fine for **self-hosted** (trusted infra), and the only option for a *dumb*
    SMB/NFS export to devices without our software.
  - **Model B (zero-knowledge):** the client holds a shared **group key**,
    encrypts before upload and decrypts on read; the **server erasure-codes and
    distributes only ciphertext** and holds the storage credentials. All members
    read (group key); the server can't read; a compromised client has no storage
    creds (limited blast radius). Works with the virtual-drive UX because our
    client decrypts locally. Required for any **SaaS** offering.
  - The drive is always our **virtual filesystem** (nothing stored on the client;
    streamed on demand), so Model B is compatible with the drive UX.
  - Member removal = rotate the group key (past data already seen stays seen).
  - Transport (TLS / per-client auth) is separate and always on — it does **not**
    by itself hide content from the server.
- **Caching server** (holds fetched files, refreshes on write) — planned
- **Sync** via signed append-only log / CRDTs; member add/remove with re-encryption — planned
- **Audit log** (who did what) — planned (Enterprise)
- **Enterprise emergency key** (e.g. Shamir among officers) — idea
- **Clustering** (Enterprise, paid) — planned
- **MDM deployment & management** (push client + config to fleets; esp. Enterprise) — planned
- **Mobile clients against the team/enterprise server** — planned
- **Central config deployment**: policy file exists; add **GPO/ADMX templates + Windows registry source** and the **Linux equivalent** (managed `/etc` + config-management) — planned (Team/Enterprise)

### Clients & platforms
- **Windows Explorer integration** (Cloud Files API and/or WinFsp drive) — planned
- **Linux FUSE mount** — planned
- **Android** (Kotlin, Storage Access Framework) — planned (grant scope)
- **iOS** (Swift, File Provider Extension) — planned (grant scope)
- **macOS** (Finder / File Provider integration) — planned (external Apple expertise)
- **Fully static Linux build** — done: `x86_64-unknown-linux-musl` links statically (TLS on rustls+ring, no OpenSSL/glibc), verified in WSL; CI workflow builds and uploads it. **Debian package** — built (`feat/deb-package`): `packaging/deb/build-deb.sh` (program + WASM plugins under `/usr/lib/mistarcs/plugins`), `packaging/deb/publish.sh` (index, signed locally), repository `MistARCs/apt` on GitHub Pages; checked in Tails 7.19.1: `apt-get update` verifies the signed source next to Tails' own over Tor, `apt-get install mistarcs` works, the plugins are found. Open: the first package signed with the real key; Tails persistence (source list and key that survive a restart, Additional Software)
- **Reproducible builds + signed releases**; Debian packaging done (`packaging/deb`, signed repository MistARCs/apt); reproducible builds — planned (strip is on; LTO / pinned toolchain not yet)

### Publishing / censorship-resistance (new use case)
- **Published mode:** instead of keeping a file private, spread it across many public hosts (e.g. video platforms) and publish the **manifest + data key** (our manifest files already do catalog-free restore). Anyone with them reassembles and views it; to censor it, a party must take it down on **n − k + 1** hosts at once. Goal is **availability, not secrecy** (the key is public).
- **Read-only public locators** in the manifest (public/unlisted video IDs/URLs), so viewers need no account and nobody can delete via the manifest — never publish the storage credentials. — idea
- **Redundancy tuning:** this mode wants **low k / large n** (e.g. k=1–2 across many hosts) for maximum takedown resistance — the opposite of the efficiency tuning. — idea
- **Key-release timing (dead-man's switch etc.):** out of scope — users build their own trigger around the published manifest + key.
- **Author signature** so viewers can verify authenticity + integrity (checksums exist; add signing). — idea
- Until the key is published, the shards look like random data / encrypted footage on the hosts.

### Watcher / self-defense service
- **Self-hosted monitoring service** using only the maintenance key: detect missing/altered fragments, auto-migrate to reserve nodes, optional (delayed, confirmed) delete — planned (key split is the groundwork)

### Process / quality
- **External security/crypto audit** before any high-risk real-world use — planned
- Live tests still open: SFTP data round-trip over real accounts, the full **Tor path**, and the **cloud connectors** (OneDrive/GDrive/Dropbox/Telegram) with throwaway accounts

### Only on request (lowest priority)
- **Own CA and key pinning per account** (`ca=<file>`, `pin=sha256:…`, the fingerprint shown by `node test` / `account add` to adopt on first use, a changed pin refused until confirmed): only if users ask for it, e.g. a Tails user with an own server whose CA would otherwise be forgotten at every restart. Until then: publicly valid certificates or the own CA in the system trust store (decided 2027-01-01)

## Decisions (this round)
- **Containers on slow storages stay** (decided 2027-01-02): no automatic skipping of slow storages when containers are filled or written in privacy mode, also not in Tails. Which storages a file goes to is the user's decision (`put --nodes`, `[defaults] nodes`, placement settings); downloads use the fastest storages anyway.
- **Compression:** optional, user-controlled; zstd in-core before encryption; exposed as a VFS folder/file setting; trade-off surfaced (see above).
- **Mobile for Team/Enterprise:** yes, against the server; plus MDM deployment (esp. Enterprise).
- **One client, editions unlock more:** same core everywhere; Team/Enterprise add the server connection. Enterprise's heavy work runs server-side; users get a network drive.
- **Max Security = Tails:** the anti-forensic promise (Tor by default, OS in RAM, no persistent traces) is made **only for Tails**. Privacy mode runs on other OSes and users may replicate a similar setup themselves, but we give **no security guarantee** there.

- **Crypto model for Team/Enterprise (decided):** **Model B (zero-knowledge, client-side group key)** is the default — it scales better (crypto distributed to clients, server stays lighter) and keeps the zero-knowledge promise. **Model A (server holds keys)** stays as an **opt-in per share**, only for dumb SMB/NFS mounts or server-side processing that needs plaintext.

## Still open
- Serving a plaintext **SMB/NFS export** from our server (Model A shares) to devices without our client is a new capability, separate from SMB/NFS as *backends*.
