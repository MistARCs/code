# Security policy

MistARCs is a **public alpha for testing only**: there has been no
independent security review yet, and formats may still change. The known
limits are listed in [ALPHA.md](ALPHA.md). Even so, security problems matter
from the start, so please report them privately.

## Supported versions

Only the current state of `main` is supported. There are no releases yet; a
fix goes into `main`.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.** Use GitHub's
private vulnerability reporting instead:

<https://github.com/MistARCs/code/security/advisories/new>

Please include:

- the version (`mistarcs version`) and the platform
- what is affected and how it can be reproduced
- what an attacker could gain (read data, recover keys, bypass Tor, run code)

Do **not** include real passwords, tokens, keys, codewords, `vault.json`,
`secrets.vault` or catalog files: use test data and placeholders.

You will get an answer as soon as possible. Please give us the chance to fix
the problem before you publish anything about it; we will credit you in the
advisory and in [HISTORY.md](HISTORY.md) unless you prefer not to be named.

## What is in scope

- encryption, key derivation and handling (vault, master key, codeword or
  YubiKey second factor, the wandering database)
- secrets kept by MistARCs (`secrets.vault`, `vault:` references), and any
  way they end up in plain text on disk or in logs and error messages
- traffic that bypasses the configured proxy (Tor / SOCKS5)
- the plugin host: WASM sandbox escapes, native plugins loaded without the
  user's consent, plugin manifests that can be tampered with
- data that a storage provider could read or link, beyond what ALPHA.md
  describes

## Known limits (not new findings)

Limits already described in [ALPHA.md](ALPHA.md), for example the missing
independent audit, unsigned builds, the node list in `config.toml` being
readable in remote mode, or Windows not meeting the privacy-mode guarantees, are known and
on the [roadmap](ROADMAP.md). Reports that go beyond them are very welcome.
