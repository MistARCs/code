# Diagrams for the project page

Material for `mistarcs.github.io` (or the README). Dark-mode, English. Everything
reflects the current build; **SFTP is marked as planned** so nothing is overstated.

Files:
- `architecture.svg` — the pipeline and the open storage pool (with transformers and "add your own").
- `comparison.svg` — how MistARCs differs from rclone, restic/borg and Tahoe-LAFS.

## Embedding

```html
<img src="architecture.svg" alt="MistARCs: encrypt, split with Reed-Solomon, spread across many storages" width="100%">
<img src="comparison.svg" alt="MistARCs vs rclone, restic/borg and Tahoe-LAFS" width="100%">
```

Markdown:

```markdown
![MistARCs architecture](architecture.svg)
![Why MistARCs is different](comparison.svg)
```

> The SVGs use fixed dark colors. If you also need a light version, say so and
> I will add one (or switch to `prefers-color-scheme`). A German variant can be
> regenerated the same way.

## What the architecture diagram says

- **Pipeline (per file):** File (in RAM) → Segment (4 MB) → Encrypt
  (XChaCha20-Poly1305, per-file key) → Erasure code (Reed-Solomon, k of n) →
  n fragments (GUID names, encrypted header) → optional Transformers.
- **Transformers (optional):** turn a fragment into something a picky host
  accepts — a PNG, a WAV, an e-mail, a PDF. Only needed where a backend
  demands a certain file type; the fragments are already indistinguishable
  from random data.
- **Open storage pool:** S3, WebDAV, FTP, OneDrive, Google Drive, Dropbox,
  IMAP, Telegram, local/NAS, SFTP (planned) — **plus "Add your own": anything
  with put/get can be a backend (open plugin API).**
- **Per-file RAID, free choice:** the RAID is per *file*, not per storage. Each
  file uses a subset of the pool that you pick; not every file touches every
  storage. One fragment per storage, any k of n restore the file.

## The three differentiators (comparison.svg)

| Capability | rclone | restic/borg | Tahoe-LAFS | MistARCs |
|---|:--:|:--:|:--:|:--:|
| Zero-knowledge encryption | ✓ (crypt) | ✓ | ✓ | ✓ |
| Erasure coding (k of n) | — | — | ✓ | ✓ |
| Consumer / any clouds | ✓ | ✓ | — | ✓ |
| Per-file storage choice | — | — | — | ✓ |
| Disguise (steganography) | — | — | — | ✓ |
| Hidden / wandering index | — | — | — | ✓ |

## Paste text against "why not just rclone/restic?"

> rclone `crypt`, restic and borg encrypt well — but they put everything into
> **one** destination. If that destination fails, gets suspended or seized,
> the data is gone. Tahoe-LAFS spreads data with erasure coding, but only over
> its own storage grid. MistARCs encrypts per file, splits it with Reed-Solomon
> into `n` fragments and spreads them across **several independent, ordinary**
> storages you choose per file. Any `k` of them restore the file — losing some
> storages is part of the plan, not the end of your data.

Note: these lines only mention what exists. Before posting, re-check prices,
providers and feature lists on the page itself.
