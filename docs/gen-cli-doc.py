#!/usr/bin/env python3
"""Generates docs/cli.html (a man-page style command reference) from the
`--help` output of a mistarcs binary, so the page always matches the program.

    python docs/gen-cli-doc.py target/debug/mistarcs.exe docs/cli.html
"""
import datetime
import html
import re
import subprocess
import sys

BIN, OUT = sys.argv[1], sys.argv[2]


# ---------------------------------------------------------------- help tree

def help_of(path):
    r = subprocess.run([BIN, *path, "--help"], capture_output=True, text=True, encoding="utf-8")
    return re.sub(r"mistarcs(\.exe)?", "mistarcs", r.stdout)


def sections(text):
    lines = text.splitlines()
    about, i = [], 0
    while i < len(lines) and not lines[i].startswith("Usage:"):
        about.append(lines[i])
        i += 1
    usage = lines[i][len("Usage:"):].strip() if i < len(lines) else ""
    secs, cur = {}, None
    for line in lines[i + 1:]:
        m = re.match(r"^([A-Z][A-Za-z ]+):$", line)
        if m:
            cur = m.group(1)
            secs[cur] = []
        elif cur:
            secs[cur].append(line)
    return " ".join(a.strip() for a in about if a.strip()), usage, secs


def entries(block):
    out = []
    for line in block:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        m = re.match(r"^\s{2,6}(\S.*?)(?:\s{2,}(.*))?$", line)
        if m and indent <= 6:
            out.append([m.group(1).strip(), (m.group(2) or "").strip()])
        elif out:
            out[-1][1] = (out[-1][1] + " " + line.strip()).strip()
    return out


def walk(path):
    about, usage, secs = sections(help_of(path))
    node = {
        "path": path,
        "about": about,
        "usage": usage,
        "arguments": entries(secs.get("Arguments", [])),
        "options": [o for o in entries(secs.get("Options", [])) if not o[0].startswith(("-h,", "-V,", "--help"))],
        "commands": [],
    }
    for name, desc in entries(secs.get("Commands", [])):
        if name != "help":
            child = walk(path + [name])
            child["summary"] = desc
            node["commands"].append(child)
    return node


tree = walk([])
# only the number: the build info (branch, commit) does not belong on the page
version = subprocess.run([BIN, "--version"], capture_output=True, text=True).stdout.strip().split(" (")[0]
global_opts = {tuple(o) for o in tree["options"]}


def drop_globals(n):
    for c in n["commands"]:
        c["options"] = [o for o in c["options"] if tuple(o) not in global_opts]
        drop_globals(c)


drop_globals(tree)
by_name = {c["path"][0]: c for c in tree["commands"]}

# ------------------------------------------------------------ fixed content

GROUPS = [
    ("SETUP", ["init", "shell", "unlock", "version", "vault", "plugins"]),
    ("STORAGE NODES AND ACCOUNTS", ["account", "node", "oauth"]),
    ("FILES", ["put", "get", "info", "export", "import"]),
    ("VIRTUAL FILE SYSTEM", ["ls", "cd", "pwd", "md", "rd", "mv", "cp", "rm", "trash", "attr", "tree", "du", "find", "settings", "lcd", "lpwd", "lls"]),
    ("HEALTH", ["health", "scan", "repair", "orphans", "pending", "defrag", "move-fragments"]),
    ("WANDERING DATABASE", ["db"]),
]

KINDS = [
    ("local", "professional", "files in a directory (USB drive, NAS mount)"),
    ("s3", "professional", "S3 and S3-compatible storage"),
    ("ftp", "professional", "FTP and explicit FTPS"),
    ("sftp", "professional", "SSH/SFTP; needs host_key"),
    ("webdav", "professional", "WebDAV (Nextcloud, ownCloud, ...)"),
    ("smb", "professional", "SMB 3.1.1 share, signed (encrypted where demanded)"),
    ("onedrive", "consumer", "Microsoft Graph; OAuth"),
    ("gdrive", "consumer", "Google Drive; OAuth"),
    ("dropbox", "consumer", "Dropbox; OAuth"),
    ("imap", "experimental", "fragments as mail attachments; tls = implicit|starttls|none"),
    ("telegram", "experimental", "fragments as bot documents in a chat; no listing"),
]

VALUES = [
    ("env:NAME", "read from the environment, else from secrets.env"),
    ("ask / ask:Label", "asked once per run (hidden input)"),
    ("vault:node/option", "stored encrypted in secrets.vault (written by account add)"),
]

HOST_OPTS = [
    ("jurisdiction", "country of the provider's seat (XX); placement keeps any k fragments out of one jurisdiction"),
    ("data_location", "where the data lies (informational)"),
    ("weight", "share of the fragments for this node (default: measured speed)"),
    ("max_concurrency", "parallel streams to this node"),
    ("max_file_size", "largest object stored on this node, e.g. 20MB (at least 128KB)"),
    ("throttle_kbps", "artificial bandwidth limit (tests, demos)"),
    ("transform", "video: store fragments as AVI videos"),
]

ENV = [
    ("MISTARCS_HOME", "home directory (as --home)"),
    ("MISTARCS_ENV_FILE", "env file for env: values (as --env-file)"),
    ("MISTARCS_PASSWORD", "master password (scripts; prefer the prompt)"),
    ("MISTARCS_CODEWORD", "codeword of the wandering database"),
    ("MISTARCS_NEW_CODEWORD", "the new codeword for db factor codeword"),
    ("MISTARCS_YUBIKEY_SECRET", "YubiKey backup secret (40 hex digits) instead of the key"),
    ("MISTARCS_MANIFEST_PASSWORD", "password of manifest files"),
    ("MISTARCS_NEW_SLOT_PASSWORD", "password for vault slot add"),
    ("MISTARCS_OAUTH_CLIENT_SECRET", "client secret for oauth"),
    ("MISTARCS_PLUGINS_DIR", "folder of your own plugins"),
    ("MISTARCS_PLUGIN_DEBUG", "show plugin debug messages on stderr"),
    ("MISTARCS_TPM_DEVICE", "Linux: another TPM device, or tcp:host:port for a simulator (tests)"),
    ("MISTARCS_DEV_ALLOW_ANY_STORAGE", "1: allow consumer/experimental storage in team mode (tests)"),
]

FILES = [
    ("<home>/config.toml", "nodes, defaults, [db], [proxy], [plugins]"),
    ("<home>/vault.json", "master key, encrypted with the master password (key slots)"),
    ("<home>/catalog.enc", "the catalog: one manifest per file, encrypted"),
    ("<home>/secrets.vault", "account credentials (vault: values), encrypted"),
    ("<home>/secrets.env", "KEY=VALUE lines for env: values (oauth writes tokens here)"),
    ("<home>/unlock/unlock.sealed", "second factor sealed by this PC's TPM (db unlock tpm)"),
    ("<home>/speed.json, scan.json", "measured node speeds, scan progress"),
    ("<home>/plugins/", "your own plugins (activate with plugins activate)"),
    ("<binary dir>/plugins/", "official plugins (storage, security providers such as factor_yubikey), loaded automatically"),
    ("policy.toml", "administrator policy: %ProgramData%\\MistARCs\\ or /etc/mistarcs/"),
]
HOME_NOTE = "&lt;home&gt; is %APPDATA%\\MistARCs on Windows and ~/.config/mistarcs on Linux."

EXIT = [
    ("0", "success; all files healthy"),
    ("1", "error"),
    ("2", "partial success; at least one file degraded (still readable)"),
    ("3", "at least one file lost (fewer than k fragments left)"),
]

# ------------------------------------------------------------------- render

e = html.escape


def fmt_usage(u):
    """Placeholders <X> and [X] in the man-page underline style."""
    out = e(u)
    out = re.sub(r"(&lt;[A-Z_]+&gt;)", r'<span class="a">\1</span>', out)
    out = re.sub(r"\[([A-Z_]+)\]", r'[<span class="a">\1</span>]', out)
    return out


def fmt_text(t):
    t = e(t)
    # option names never break at their hyphens
    t = re.sub(r"(?<![\w-])(--?[a-z][a-z0-9-]*)", r'<span class="nw">\1</span>', t)
    t = re.sub(r"\[default: ([^\]]+)\]", r'<span class="d">[default: \1]</span>', t)
    t = re.sub(r"\[env: ([A-Z_]+)=?\]", r'<span class="d">[env: \1]</span>', t)
    t = re.sub(r"\[alias: ([a-z-]+)\]", r'<span class="d">[alias: \1]</span>', t)
    return t


def anchor(path):
    return "cmd-" + "-".join(path)


def dl(items, cls="o"):
    if not items:
        return ""
    rows = "".join(f'<dt class="{cls}">{fmt_usage(k)}</dt><dd>{fmt_text(v)}</dd>' for k, v in items)
    return f"<dl>{rows}</dl>"


def command(n):
    """A leaf command: synopsis line, description, arguments, options."""
    name = " ".join(n["path"])
    usage = n["usage"].replace("[OPTIONS] ", "[OPTIONS] ") if n["usage"] else f"mistarcs {name}"
    body = f'<p class="desc">{fmt_text(n["about"] or n.get("summary", ""))}</p>'
    body += dl(n["arguments"], "a")
    body += dl(n["options"])
    return f'<div class="cmd" id="{anchor(n["path"])}"><p class="syn">{fmt_usage(usage)}</p><div class="in">{body}</div></div>'


def flatten(n):
    if not n["commands"]:
        return [n]
    out = []
    for c in n["commands"]:
        out += flatten(c)
    return out


parts = []
index = []
for title, names in GROUPS:
    leaves = []
    for name in names:
        leaves += flatten(by_name[name])
    parts.append(f"<h2>{title}</h2>" + "".join(command(n) for n in leaves))
    index.append((title, leaves))
missing = set(by_name) - {n for _, ns in GROUPS for n in ns}
if missing:
    sys.exit(f"commands without a group: {sorted(missing)}")

index_html = "".join(
    f'<p class="idx"><span class="ih">{e(t.lower())}</span><span>'
    + " ".join(f'<a href="#{anchor(n["path"])}">{e(" ".join(n["path"]))}</a>' for n in leaves)
    + "</span></p>"
    for t, leaves in index
)


def table(rows):
    return "<dl>" + "".join(f'<dt class="o">{e(a)}</dt><dd>{fmt_text(b)}</dd>' for a, b in rows) + "</dl>"


kinds = "<dl>" + "".join(f'<dt class="o">{e(k)}</dt><dd><span class="d">{e(c)}</span> {e(d)}</dd>' for k, c, d in KINDS) + "</dl>"
today = datetime.date.today().isoformat()
count = sum(len(ls) for _, ls in index)

page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>mistarcs(1)</title>
<style>
:root {{ color-scheme: dark; }}
* {{ box-sizing: border-box; }}
html {{ background: #0e0f11; }}
body {{
  margin: 0 auto; padding: 2.5rem 1.5rem 4rem; max-width: 92ch;
  color: #c9ccd1; background: #0e0f11;
  font: 14px/1.55 ui-monospace, "Cascadia Mono", "SF Mono", Menlo, Consolas, monospace;
}}
header, footer {{ display: flex; justify-content: space-between; color: #7d828a; }}
footer {{ margin-top: 3rem; border-top: 1px solid #23262b; padding-top: .8rem; }}
h2 {{ color: #f2f3f5; font-size: 14px; font-weight: 700; letter-spacing: .02em; margin: 2.2rem 0 .6rem; }}
p {{ margin: 0 0 .6rem; }}
.in, section > p, section > dl {{ margin-left: 7ch; }}
.syn {{ color: #f2f3f5; font-weight: 700; margin: 1.1rem 0 .25rem; }}
.syn .a, dt .a {{ font-weight: 400; }}
.a {{ text-decoration: underline; text-underline-offset: 2px; color: #d7c38a; }}
.d {{ color: #7d828a; }}
.nw {{ white-space: nowrap; }}
.desc {{ margin-bottom: .35rem; }}
dl {{ display: grid; grid-template-columns: max-content 1fr; gap: .15rem 2ch; margin: .2rem 0 .4rem; }}
dt {{ color: #e6e8eb; white-space: nowrap; }}
dt.a {{ text-decoration: none; }}
dd {{ margin: 0; }}
a {{ color: #8fb4d9; text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
.idx {{ margin: .15rem 0; display: grid; grid-template-columns: 27ch 1fr; }}
.ih {{ color: #7d828a; }}
.idx a {{ margin-right: 1.2ch; white-space: nowrap; }}
@media (max-width: 700px) {{
  .in, section > p, section > dl {{ margin-left: 2ch; }}
  dl {{ grid-template-columns: 1fr; }} dd {{ margin: 0 0 .4rem 2ch; }} dt {{ white-space: normal; }}
  .idx {{ grid-template-columns: 1fr; }}
}}
</style>
</head>
<body>
<header><span>MISTARCS(1)</span><span>MistARCs Manual</span><span>MISTARCS(1)</span></header>

<section>
<h2>NAME</h2>
<p>mistarcs &mdash; {e(tree["about"])}</p>
</section>

<section>
<h2>SYNOPSIS</h2>
<p class="syn">{fmt_usage(tree["usage"])}</p>
</section>

<section>
<h2>DESCRIPTION</h2>
<p>Files are encrypted on this computer (XChaCha20-Poly1305), split with Reed&ndash;Solomon erasure coding into
n fragments of which any k restore them, and spread across storage nodes. Storage is reached only through
plugins; nodes keep nothing readable. Every command accepts the global options below and <b>--json</b>.</p>
</section>

<section>
<h2>COMMAND INDEX</h2>
{index_html}
</section>

<section>
<h2>GLOBAL OPTIONS</h2>
{dl(tree["options"])}
</section>

{"".join(parts)}

<section>
<h2>NODE KINDS</h2>
<p>For <b>node add --kind</b> and <b>account add</b>; each kind is a plugin.</p>
{kinds}
</section>

<section>
<h2>OPTION VALUES</h2>
<p>Secret node options never need to sit in config.toml:</p>
{table(VALUES)}
<p>Options for every kind, handled by MistARCs itself:</p>
{table(HOST_OPTS)}
</section>

<section>
<h2>ENVIRONMENT</h2>
{table(ENV)}
</section>

<section>
<h2>FILES</h2>
{table(FILES)}
<p class="d">{HOME_NOTE}</p>
</section>

<section>
<h2>EXIT STATUS</h2>
{table(EXIT)}
</section>

<footer><span>{e(version)}</span><span>{count} commands</span><span>{today}</span></footer>
</body>
</html>
"""
open(OUT, "w", encoding="utf-8", newline="\n").write(page)
print(f"{OUT}: {count} commands")
