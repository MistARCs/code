#!/usr/bin/env python3
"""Renders docs/demo/mistarcs-demo.gif: init, accounts, upload, what a storage
sees, download, verify.

The terminal text is the output of the live test on 2026-12-28 (1 GB file,
Google Drive, OneDrive, S3, SMB, IMAP); paths and hosts are left out. The
storage view is a schematic drawing, not a screenshot of the provider.

    python docs/demo/make-demo-gif.py [--lang en|de] [--out FILE]

Needs Pillow (pip install pillow) and a monospace font (Cascadia Mono or
Consolas on Windows, DejaVu Sans Mono on Linux).
"""

import argparse
import os
import random
import sys

from PIL import Image, ImageDraw, ImageFont

W, H = 1000, 620
BG = (13, 17, 23)
PANEL = (22, 27, 34)
BORDER = (48, 54, 61)
TEXT = (201, 209, 217)
DIM = (139, 148, 158)
GREEN = (63, 185, 80)
BLUE = (88, 166, 255)
YELLOW = (210, 153, 34)
VIOLET = (188, 140, 255)
ACCENT = (57, 197, 187)

TEXTS = {
    "en": {
        "steps": ["init", "accounts", "upload", "in the cloud", "download", "verify"],
        "captions": [
            "One master password. Keys never leave this computer.",
            "Five real storages: Google Drive, OneDrive, S3, SMB, IMAP.",
            "Encrypted, cut into 4 MiB segments, 5 fragments each: any 3 restore it.",
            "What the provider sees: random names, encrypted pieces, no content.",
            "Per segment the fastest 3 of 5 storages are used.",
            "Bit-identical: the same SHA-256 as the original.",
        ],
        "title": "MistARCs",
        "subtitle": "zero-knowledge storage across many clouds",
        "intro": "1 GB, five storages, a live run",
        "cloud_note": ["random names", "encrypted fragments", "1.33 MB each; only a file's\nlast piece is shorter", "no file names, no types"],
        "items": "items",
        "identical": "identical",
        "outro1": "Any 3 of 5 storages are enough.",
        "outro2": "Two may fail or vanish: the file still comes back.",
        "schematic": "schematic view",
        "cols": ["Name", "Modified", "Size"],
    },
    "de": {
        "steps": ["init", "Konten", "Upload", "in der Cloud", "Download", "Prüfung"],
        "captions": [
            "Ein Master-Passwort. Die Schlüssel verlassen den Rechner nie.",
            "Fünf echte Speicher: Google Drive, OneDrive, S3, SMB, IMAP.",
            "Verschlüsselt, in 4-MiB-Abschnitte zerlegt, je 5 Fragmente: 3 reichen.",
            "Was der Anbieter sieht: Zufallsnamen, verschlüsselte Stücke, kein Inhalt.",
            "Pro Abschnitt werden die schnellsten 3 von 5 Speichern genutzt.",
            "Bitgenau: derselbe SHA-256 wie das Original.",
        ],
        "title": "MistARCs",
        "subtitle": "Zero-Knowledge-Speicher über viele Clouds",
        "intro": "1 GB, fünf Speicher, ein echter Durchlauf",
        "cloud_note": ["Zufallsnamen", "verschlüsselte Fragmente", "je 1,33 MB; nur das letzte\nStück einer Datei ist kürzer", "keine Dateinamen, keine Typen"],
        "items": "Elemente",
        "identical": "identisch",
        "outro1": "3 von 5 Speichern genügen.",
        "outro2": "Zwei dürfen ausfallen oder verschwinden: die Datei kommt zurück.",
        "schematic": "schematische Ansicht",
        "cols": ["Name", "Geändert", "Größe"],
    },
}

HASH = "A25A9F1E0A38D8BF46CA1C8BBA0AED23C10D44893D1004C382DB0CB3B1BA3CFF"
NODES = [("gd", "gdrive"), ("mail", "imap"), ("od", "onedrive"), ("s3", "s3"), ("smb", "smb")]


def font(names, size):
    dirs = [os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts"),
            "/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/TTF", "/Library/Fonts"]
    for n in names:
        for d in dirs:
            p = os.path.join(d, n)
            if os.path.exists(p):
                return ImageFont.truetype(p, size)
    sys.exit(f"no font found among {names}")


MONO = ["CascadiaMono.ttf", "consola.ttf", "DejaVuSansMono.ttf", "Menlo.ttc"]
SANS = ["segoeui.ttf", "DejaVuSans.ttf", "Arial.ttf"]
SANS_B = ["segoeuib.ttf", "DejaVuSans-Bold.ttf", "Arial Bold.ttf"]
F_MONO = font(MONO, 15)
F_SANS = font(SANS, 15)
F_SANS_B = font(SANS_B, 15)
F_CAP = font(SANS, 17)
F_BIG = font(SANS_B, 54)
F_MID = font(SANS, 24)
LINE = 21
TERM_TOP = 118
TERM_X = 44


class Film:
    def __init__(self, t):
        self.t = t
        self.frames = []  # (image, ms)

    def add(self, img, ms):
        self.frames.append((img, ms))

    def header(self, d, step):
        # step chips
        x = 32
        for i, name in enumerate(self.t["steps"]):
            label = f"{i + 1}  {name}"
            w = int(d.textlength(label, font=F_SANS_B)) + 24
            active = i == step
            done = i < step
            fill = ACCENT if active else PANEL
            d.rounded_rectangle((x, 18, x + w, 46), radius=14, fill=fill,
                                outline=ACCENT if (active or done) else BORDER)
            d.text((x + 12, 21), label, font=F_SANS_B, fill=BG if active else (TEXT if done else DIM))
            x += w + 10
        d.text((32, 60), self.t["captions"][step], font=F_CAP, fill=TEXT)

    def canvas(self, step):
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        self.header(d, step)
        # terminal window
        d.rounded_rectangle((24, 92, W - 24, H - 20), radius=10, fill=PANEL, outline=BORDER)
        for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            d.ellipse((40 + i * 20, 102, 50 + i * 20, 112), fill=c)
        return img, d


def check(d, x, y, color, size=14):
    d.line([(x, y + size * 0.55), (x + size * 0.38, y + size * 0.9), (x + size, y + size * 0.1)], fill=color, width=3)


def draw_lines(d, lines, top=TERM_TOP):
    """lines: list of list of (text, color)"""
    y = top
    for segs in lines:
        x = TERM_X
        for text, color in segs:
            d.text((x, y), text, font=F_MONO, fill=color)
            x += d.textlength(text, font=F_MONO)
        y += LINE
    return y


PROMPT = [("PS C:\\demo> ", BLUE)]


def cmd_line(cmd, upto=None):
    shown = cmd if upto is None else cmd[:upto]
    return PROMPT + [(shown, TEXT)]


def type_cmd(film, step, history, cmd, extra=None):
    """Types `cmd` after `history`; returns the history with the command."""
    for i in range(0, len(cmd) + 1, 2):
        img, d = film.canvas(step)
        y = draw_lines(d, history + [cmd_line(cmd, i) + [("█", DIM)]])
        if extra:
            extra(d, y)
        film.add(img, 45)
    hist = history + [cmd_line(cmd)]
    img, d = film.canvas(step)
    draw_lines(d, hist)
    film.add(img, 500)
    return hist


def still(film, step, lines, ms, extra=None):
    img, d = film.canvas(step)
    y = draw_lines(d, lines)
    if extra:
        extra(d, y)
    film.add(img, ms)


def title(film):
    t = film.t
    for alpha in (0.25, 0.5, 0.75, 1.0):
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        c = tuple(int(BG[i] + (ACCENT[i] - BG[i]) * alpha) for i in range(3))
        ct = tuple(int(BG[i] + (TEXT[i] - BG[i]) * alpha) for i in range(3))
        cw = d.textlength(t["title"], font=F_BIG)
        d.text(((W - cw) / 2, 210), t["title"], font=F_BIG, fill=c)
        sw = d.textlength(t["subtitle"], font=F_MID)
        d.text(((W - sw) / 2, 290), t["subtitle"], font=F_MID, fill=ct)
        iw = d.textlength(t["intro"], font=F_CAP)
        d.text(((W - iw) / 2, 350), t["intro"], font=F_CAP, fill=tuple(int(v * alpha) for v in DIM))
        film.add(img, 2200 if alpha == 1.0 else 90)


def scene_init(film):
    h = type_cmd(film, 0, [], "mistarcs init")
    h = h + [[("New master password: ", TEXT)]]
    still(film, 0, h, 900)
    h = h + [[("Repeat master password: ", TEXT)]]
    still(film, 0, h, 900)
    out = [
        [("created ", DIM), ("C:\\demo\\home\\config.toml", TEXT)],
        [("created ", DIM), ("C:\\demo\\home\\vault.json", TEXT)],
        [("Keep a backup of vault.json: without it the password alone cannot decrypt your files.", YELLOW)],
    ]
    for i in range(1, len(out) + 1):
        still(film, 0, h + out[:i], 250)
    still(film, 0, h + out, 2600)


def scene_accounts(film):
    h = type_cmd(film, 1, [], "mistarcs account list")
    rows = [
        [("NAME     KIND       SIGN-IN", DIM)],
        [("gd       ", TEXT), ("gdrive     ", VIOLET), ("oauth (code)", DIM)],
        [("mail     ", TEXT), ("imap       ", VIOLET), ("fields", DIM)],
        [("od       ", TEXT), ("onedrive   ", VIOLET), ("oauth (device code)", DIM)],
        [("s3       ", TEXT), ("s3         ", VIOLET), ("fields", DIM)],
        [("smb      ", TEXT), ("smb        ", VIOLET), ("fields", DIM)],
    ]
    for i in range(1, len(rows) + 1):
        still(film, 1, h + rows[:i], 160)
    still(film, 1, h + rows + [[]] + [[("secrets of all accounts: encrypted in secrets.vault", DIM)]], 2800)


def node_bars(d, y, counts, total, label_counts=True, mibs=None):
    """Five storage boxes with fill bars."""
    top = max(y + 18, 330)
    bw = (W - 2 * TERM_X - 4 * 16) / 5
    for i, (name, kind) in enumerate(NODES):
        x0 = TERM_X + i * (bw + 16)
        d.rounded_rectangle((x0, top, x0 + bw, top + 150), radius=8, fill=BG, outline=BORDER)
        d.text((x0 + 12, top + 10), name, font=F_SANS_B, fill=TEXT)
        d.text((x0 + 12, top + 32), kind, font=F_SANS, fill=VIOLET)
        frac = counts[i] / total
        d.rounded_rectangle((x0 + 12, top + 70, x0 + bw - 12, top + 88), radius=5, fill=PANEL, outline=BORDER)
        if frac > 0:
            d.rounded_rectangle((x0 + 12, top + 70, x0 + 12 + (bw - 24) * frac, top + 88), radius=5, fill=ACCENT)
        if label_counts:
            d.text((x0 + 12, top + 100), f"{counts[i]} fragments", font=F_MONO, fill=DIM)
            mib = mibs[i] if mibs else counts[i] * 1.3335
            d.text((x0 + 12, top + 120), f"{mib:.1f} MiB", font=F_MONO, fill=DIM)


def scene_upload(film):
    cmd = "mistarcs put nvdriver.exe /test/nvdriver.exe"
    h = type_cmd(film, 2, [], cmd, extra=lambda d, y: node_bars(d, y, [0] * 5, 247))
    total = 247
    steps = [1, 4, 9, 16, 26, 38, 52, 68, 85, 103, 122, 141, 160, 178, 195, 210, 223, 233, 240, 245, 247]
    for s in steps:
        line = [[("upload: segment ", DIM), (f"{s}/{total}", TEXT)]]
        still(film, 2, h + line, 110, extra=lambda d, y, s=s: node_bars(d, y, [s] * 5, total))
    done = h + [
        [("/test/nvdriver.exe (987.7 MiB) stored as ", TEXT), ("1235 fragments", GREEN),
         (" across 5 nodes", TEXT)],
        [("(5 per segment); any 3 of 5 fragments can restore it", TEXT)],
    ]
    still(film, 2, done, 3600, extra=lambda d, y: node_bars(d, y, [total] * 5, total))


def guid(rng):
    h = "%032x" % rng.getrandbits(128)
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-{'89ab'[rng.randrange(4)]}{h[17:20]}-{h[20:32]}"


def scene_cloud(film):
    t = film.t
    rng = random.Random(28122026)
    names = sorted(guid(rng) for _ in range(247))
    sizes = ["1.33 MB"] * 247
    sizes[66] = "1.23 MB"  # the file's last segment is shorter
    times = [f"28.12.2026 15:{41 + i * 7 // 247:02d}" for i in range(247)]
    visible = 14
    offsets = [0] * 8 + list(range(0, 60, 3)) + [60] * 14
    for k, off in enumerate(offsets):
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        film.header(d, 3)
        # browser-like panel, no provider branding
        d.rounded_rectangle((24, 92, 690, H - 20), radius=10, fill=PANEL, outline=BORDER)
        d.text((44, 104), "od  ·  onedrive   ›   mistarcs", font=F_SANS_B, fill=TEXT)
        d.text((44, 126), t["schematic"], font=F_SANS, fill=DIM)
        d.line((24, 152, 690, 152), fill=BORDER)
        for x, col in zip((44, 430, 600), t["cols"]):
            d.text((x, 160), col, font=F_SANS_B, fill=DIM)
        y = 188
        for i in range(off, off + visible):
            d.text((44, y), "▢", font=F_MONO, fill=DIM)
            d.text((66, y), names[i], font=F_MONO, fill=TEXT)
            d.text((430, y), times[i], font=F_MONO, fill=DIM)
            d.text((600, y), sizes[i], font=F_MONO, fill=YELLOW if sizes[i] != "1.33 MB" else TEXT)
            y += 27
        d.line((24, H - 52, 690, H - 52), fill=BORDER)
        d.text((44, H - 44), f"247 {t['items']}  ·  329 MB", font=F_SANS, fill=DIM)
        # notes on the right
        shown = min(len(t["cloud_note"]), 1 + k // 5)
        ny = 140
        for note in t["cloud_note"][:shown]:
            check(d, 716, ny + 4, GREEN)
            d.multiline_text((742, ny), note, font=F_CAP, fill=TEXT, spacing=4)
            ny += 40 + 24 * note.count("\n")
        film.add(img, 160 if k < len(offsets) - 1 else 3200)


def scene_download(film):
    cmd = "mistarcs get /test/nvdriver.exe -o nvdriver.back"
    h = type_cmd(film, 4, [], cmd)
    for s in [3, 14, 31, 55, 84, 116, 148, 179, 207, 229, 243, 247]:
        part = [round(c * s / 247) for c in (83, 75, 90, 247, 246)]
        still(film, 4, h + [[("download: segment ", DIM), (f"{s}/247", TEXT)]], 110,
              extra=lambda d, y, part=part: node_bars(d, y, part, 247))
    out = h + [
        [("download: segment ", DIM), ("247/247", TEXT)],
        [("/test/nvdriver.exe restored to nvdriver.back (987.7 MiB)", GREEN)],
        [("23.2 s, 42.6 MiB/s", TEXT), (", speed test on first segment, 1 hedged requests", DIM)],
        [("  gd               83 fragments  110.7 MiB     1.4 MiB/s x4", TEXT)],
        [("  mail             75 fragments   99.9 MiB     7.7 MiB/s x1  slow", TEXT)],
        [("  od               90 fragments  120.0 MiB     2.2 MiB/s x4  slow", TEXT)],
        [("  s3              247 fragments  329.3 MiB     5.9 MiB/s x4", TEXT)],
        [("  smb             246 fragments  328.0 MiB     9.0 MiB/s x4", TEXT)],
    ]
    got = [83, 75, 90, 247, 246]
    mibs = [110.7, 99.9, 120.0, 329.3, 328.0]
    for i in range(len(h) + 2, len(out) + 1):
        still(film, 4, out[:i], 180)
    still(film, 4, out, 4600, extra=lambda d, y: node_bars(d, y, got, 247, mibs=mibs))


def scene_verify(film):
    t = film.t
    cmd = "Get-FileHash nvdriver.exe, nvdriver.back"
    h = type_cmd(film, 5, [], cmd)
    out = h + [
        [],
        [("Algorithm  Hash", DIM)],
        [("SHA256     ", TEXT), (HASH[:32], GREEN)],
        [("           ", TEXT), (HASH[32:], GREEN), ("   nvdriver.exe", DIM)],
        [("SHA256     ", TEXT), (HASH[:32], GREEN)],
        [("           ", TEXT), (HASH[32:], GREEN), ("   nvdriver.back", DIM)],
    ]
    still(film, 5, out, 1200)

    def badge(d, y):
        d.rounded_rectangle((TERM_X, y + 24, TERM_X + 220, y + 68), radius=10, fill=GREEN)
        check(d, TERM_X + 18, y + 38, BG, 16)
        d.text((TERM_X + 46, y + 33), t["identical"], font=F_CAP, fill=BG)
    still(film, 5, out, 3400, extra=badge)


def outro(film):
    t = film.t
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    for text, f, color, y in [(t["outro1"], F_MID, TEXT, 240), (t["outro2"], F_CAP, DIM, 290),
                              (t["title"], F_SANS_B, ACCENT, 380)]:
        w = d.textlength(text, font=f)
        d.text(((W - w) / 2, y), text, font=f, fill=color)
    film.add(img, 3800)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lang", choices=sorted(TEXTS), default="en")
    ap.add_argument("--out")
    a = ap.parse_args()
    here = os.path.dirname(os.path.abspath(__file__))
    out = a.out or os.path.join(here, "mistarcs-demo.gif" if a.lang == "en" else f"mistarcs-demo-{a.lang}.gif")

    film = Film(TEXTS[a.lang])
    title(film)
    scene_init(film)
    scene_accounts(film)
    scene_upload(film)
    scene_cloud(film)
    scene_download(film)
    scene_verify(film)
    outro(film)

    # one shared palette from representative frames, so colours do not flicker
    picks = [film.frames[i][0] for i in range(0, len(film.frames), max(1, len(film.frames) // 12))]
    sheet = Image.new("RGB", (W, H * len(picks)))
    for i, p in enumerate(picks):
        sheet.paste(p, (0, i * H))
    pal = sheet.quantize(colors=96, method=Image.Quantize.MEDIANCUT)
    frames = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f, _ in film.frames]
    durations = [ms for _, ms in film.frames]
    frames[0].save(out, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    total = sum(durations) / 1000
    print(f"{out}: {len(frames)} frames, {total:.1f} s, {os.path.getsize(out) / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
