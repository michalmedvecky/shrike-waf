"""Synthetic inputs for the benign lab: names, text, files, browsers.

Everything here is generated. No value comes from a real person or a real
site. The aim is variety of benign input, including the benign inputs that
look odd to a WAF (apostrophes in names, code in a wiki page, HTML in a
blog post, non-Latin scripts), because those are where false positives
come from.
"""

import io
import json
import random
import struct
import zlib

FIRST = [
    "Ada", "Bruno", "Chen", "Dana", "Emil", "Fatima", "Goran", "Hana", "Ines",
    "Jonas", "Kofi", "Lena", "Mateo", "Nadia", "Oskar", "Priya", "Quentin",
    "Rosa", "Sven", "Tereza", "Uma", "Viktor", "Wen", "Xenia", "Yusuf", "Zuzana",
    "Seán", "Zoë", "Jürgen", "Ľubica", "Søren", "Ana-María",
]
LAST = [
    "Novak", "Schmidt", "Garcia", "Kowalski", "Ito", "Okafor", "Dubois",
    "Svoboda", "Rossi", "O'Brien", "D'Angelo", "van der Berg", "Nguyen",
    "Müller", "Dvořák", "Smith-Jones", "Al-Sayed", "Kim", "Horváth", "Zelená",
]
WORDS_EN = (
    "garden tomato compost bicycle repair chain kettle recipe soup bread oven "
    "weekend hiking trail map rain jacket library book chapter notes meeting "
    "agenda budget invoice report draft review release update backup server "
    "photo album camera lens sunset river bridge village market cheese coffee "
    "tea mug desk lamp chair window plant seed spring summer autumn winter "
    "school homework project deadline team sprint ticket feature bug fix test "
    "music guitar lesson concert ticket travel train station platform delay"
).split()
WORDS_CS = "zahrada rajče kolo oprava řetěz konvice recept polévka chléb trouba víkend výlet mapa déšť bunda knihovna kniha schůzka rozpočet faktura zpráva".split()
WORDS_DE = "Garten Tomate Fahrrad Reparatur Kette Wasserkocher Rezept Suppe Brot Ofen Wochenende Wanderung Karte Regen Jacke Bücherei Besprechung Rechnung Straße Größe".split()
WORDS_ES = "jardín tomate bicicleta reparación cadena receta sopa pan horno fin semana excursión mapa lluvia chaqueta biblioteca reunión factura informe año niño".split()
WORDS_JA = "庭 トマト 自転車 修理 レシピ スープ パン 週末 ハイキング 地図 雨 図書館 会議 予算 請求書 報告".split()
WORDS_UK = "сад помідор велосипед ремонт рецепт суп хліб вихідні похід карта дощ бібліотека зустріч".split()

LANG_WORDS = {
    "en": WORDS_EN, "cs": WORDS_CS, "de": WORDS_DE, "es": WORDS_ES,
    "ja": WORDS_JA, "uk": WORDS_UK,
}

# (Accept-Language, word list key)
LOCALES = [
    ("en-US,en;q=0.9", "en"), ("en-GB,en;q=0.8", "en"),
    ("cs-CZ,cs;q=0.9,en;q=0.6", "cs"), ("sk-SK,sk;q=0.9,cs;q=0.7,en;q=0.5", "cs"),
    ("de-DE,de;q=0.9,en;q=0.7", "de"), ("de-AT,de;q=0.8", "de"),
    ("es-ES,es;q=0.9", "es"), ("es-MX,es;q=0.8,en;q=0.5", "es"),
    ("ja-JP,ja;q=0.9,en;q=0.5", "ja"), ("uk-UA,uk;q=0.9,en;q=0.4", "uk"),
    ("fr-FR,fr;q=0.9,en;q=0.6", "en"), ("pt-BR,pt;q=0.9,en;q=0.6", "en"),
]

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
]
MOBILE = [
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; SM-A536B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
]
CLIENTS = [
    "python-requests/2.28.1", "curl/7.88.1", "curl/8.11.0", "Go-http-client/1.1",
    "okhttp/4.12.0", "axios/1.7.7", "PostmanRuntime/7.43.0", "node-fetch/1.0 (+https://github.com/bitinn/node-fetch)",
    "Nextcloud-android/3.30.4", "Mozilla/5.0 (Linux) mirall/3.15.0 (Nextcloud, linux-6.1.0 ClientArchitecture: x86_64 OsArchitecture: x86_64)",
    "git/2.39.5", "Vikunja-Mobile/0.24 Dart/3.5",
]
CRAWLERS = [
    "Mozilla/5.0 (compatible; LabCrawler/1.0; +http://www.lab.test/bot)",
    "Mozilla/5.0 (compatible; SiteAuditBot/0.9)",
    "Wget/1.21.3",
    "Mozilla/5.0 (compatible; LinkChecker/10.2)",
]

SNIPPETS = [
    # Benign technical text that contains characters and keywords a naive
    # filter may dislike.
    "To list the tables run `SELECT name FROM sqlite_master WHERE type='table';` in the shell.",
    "Use <code>&lt;script defer&gt;</code> for the analytics tag, see the docs.",
    "The path is C:\\Users\\Public\\Documents\\report.docx, not ../shared/report.docx.",
    "Price drop: 20% off -- this week only! (Mon-Fri, 9:00-17:00)",
    "if (a < b && c > d) { return x || y; }",
    "Email me at someone@example.org or call +420 600 000 000.",
    "Grep for errors: grep -E 'error|warn' /var/log/app.log | sort | uniq -c",
    "We'll meet at O'Reilly's pub; bring the \"usual\" stuff.",
    "1 OR 2 people may join; union members get a discount.",
    "Set DROP_TABLES=false in .env before running ./migrate --dry-run",
    "${HOME}/bin is on the PATH; echo $PATH to check.",
    "x = [i**2 for i in range(10) if i % 2 == 0]",
    "<b>bold</b> and <i>italic</i> are allowed in comments.",
    "curl -X POST https://api.example.com/v1/items -d '{\"name\":\"test\"}'",
    "Wildcard search: *.txt and ?.md both work.",
]

# The file-storage applications (dufs, File Browser, WebDAV, SeaweedFS)
# have their own vocabulary, folders and file maker (storage_file), apart
# from a_file and LANG_WORDS, which the Nextcloud persona uses. The
# file-storage hosts are training data, Nextcloud is the test set: their
# folder and file names and file contents must not repeat its own, nor the
# held-out stems (training/shrike_training/hardneg.py, HELD_OUT_STEMS).
# A pipeline test checks all of this.
STORAGE_WORDS = (
    "scan contract tenancy warranty manual diagram sketch blueprint spreadsheet ledger roster "
    "timesheet payslip minutes floorplan catalogue brochure poster flyer logo palette mockup "
    "wireframe dataset sample dump snapshot archive config firmware toolkit installer keystore "
    "certificate inventory checklist compendium syllabus transcript diploma quarterly pricing "
    "schedule shipping customs permit lab results thesis slides score lyrics vinyl podcast"
).split()
STORAGE_FOLDERS = ["Scans", "Contracts", "Manuals", "Firmware", "Ledger 2025", "Smlouvy", "Handbücher", "Planos"]


def name(rng):
    return f"{rng.choice(FIRST)} {rng.choice(LAST)}"


def username(rng):
    first = rng.choice(FIRST).lower()
    base = "".join(c for c in first if c.isascii() and c.isalnum()) or "user"
    last = "".join(c for c in rng.choice(LAST).split()[-1].lower() if c.isascii() and c.isalnum())
    return f"{base}{rng.choice(['', '.', '_'])}{last[:6]}{rng.randint(1, 999)}"


def ascii_slug(text):
    out = "".join(c if c.isascii() and c.isalnum() else "-" for c in text.lower())
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-") or "item"


def email(rng, user=None):
    user = user or username(rng)
    user = "".join(c for c in user if c.isascii() and (c.isalnum() or c in "._-"))
    return f"{user}@{rng.choice(['example.org', 'example.com', 'example.net', 'mail.example.org'])}"


def words(rng, lang="en", n=None):
    n = n or rng.randint(1, 4)
    pool = LANG_WORDS.get(lang, WORDS_EN)
    sep = "" if lang == "ja" else " "
    return sep.join(rng.choice(pool) for _ in range(n))


def sentence(rng, lang="en"):
    s = words(rng, lang, rng.randint(4, 14))
    if lang != "ja":
        s = s[:1].upper() + s[1:]
    return s + rng.choice([".", ".", ".", "!", "?", "…"])


def paragraph(rng, lang="en", n=None):
    parts = [sentence(rng, lang) for _ in range(n or rng.randint(1, 5))]
    if rng.random() < 0.15:
        parts.insert(rng.randrange(len(parts) + 1), rng.choice(SNIPPETS))
    return " ".join(parts)


def markdown(rng, lang="en"):
    out = [f"# {words(rng, lang, 3).title()}", "", paragraph(rng, lang)]
    if rng.random() < 0.5:
        out += ["", "## " + words(rng, lang, 2).title()]
        out += [f"- {words(rng, lang, rng.randint(2, 5))}" for _ in range(rng.randint(2, 6))]
    if rng.random() < 0.3:
        out += ["", "```", rng.choice(SNIPPETS), "```"]
    if rng.random() < 0.3:
        out += ["", f"See [the notes](https://www.lab.test/notes/{rng.randint(1, 40)}) for details."]
    out += ["", paragraph(rng, lang)]
    return "\n".join(out)


def search_query(rng, lang="en"):
    r = rng.random()
    if r < 0.6:
        return words(rng, lang, rng.randint(1, 3))
    if r < 0.7:
        return f'"{words(rng, lang, 2)}"'
    if r < 0.8:
        return words(rng, lang, 1) + rng.choice(["*", " -" + words(rng, lang, 1), " OR " + words(rng, lang, 1)])
    if r < 0.9:
        return rng.choice(["how to " + words(rng, "en", 2), "what's new", "c++ vs rust", "50% off", "a&b", "q3 report.pdf"])
    return words(rng, lang, 1)[: rng.randint(1, 4)]  # typing, incomplete


def png(rng, w=None, h=None):
    """A small valid PNG of random colour bands."""
    w = w or rng.randint(8, 96)
    h = h or rng.randint(8, 96)
    rows = []
    for y in range(h):
        c = ((y * 7 + rng.randint(0, 3)) % 256, rng.randint(0, 255), (y * 3) % 256)
        rows.append(b"\x00" + bytes(c) * w)
    raw = zlib.compress(b"".join(rows))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", raw) + chunk(b"IEND", b""))


def pdf(rng):
    text = words(rng, "en", 6)
    body = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(body) + body + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for i, o in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % i + o + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    out.write(b"trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref))
    return out.getvalue()


def csv_file(rng):
    lines = ["date,item,amount,note"]
    for i in range(rng.randint(3, 40)):
        lines.append(f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d},{rng.choice(WORDS_EN)},{rng.randint(1, 900)}.{rng.randint(0, 99):02d},\"{words(rng, 'en', 2)}\"")
    return ("\n".join(lines) + "\n").encode()


def a_file(rng):
    """(filename, bytes, content type) of a random small file."""
    kind = rng.choice(["png", "png", "txt", "csv", "json", "pdf", "md", "bin", "jpg"])
    stem = ascii_slug(words(rng, "en", rng.randint(1, 3))) + rng.choice(["", f"-{rng.randint(1, 99)}", " (copy)", "_final"])
    if kind == "png":
        return stem + ".png", png(rng), "image/png"
    if kind == "txt":
        return stem + ".txt", paragraph(rng, rng.choice(list(LANG_WORDS))).encode(), "text/plain"
    if kind == "csv":
        return stem + ".csv", csv_file(rng), "text/csv"
    if kind == "json":
        doc = {"name": words(rng), "items": [{"id": i, "qty": rng.randint(1, 9)} for i in range(rng.randint(1, 8))]}
        return stem + ".json", json.dumps(doc, indent=2).encode(), "application/json"
    if kind == "pdf":
        return stem + ".pdf", pdf(rng), "application/pdf"
    if kind == "md":
        return stem + ".md", markdown(rng).encode(), "text/markdown"
    if kind == "jpg":
        # A photo-sized upload: JPEG markers around random bytes (20 to 400 KB).
        return stem + ".jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + rng.randbytes(rng.randint(20_000, 400_000)) + b"\xff\xd9", "image/jpeg"
    return stem + ".bin", bytes(rng.getrandbits(8) for _ in range(rng.randint(64, 4096))), "application/octet-stream"



def storage_slug(rng, n=None):
    """A folder or file stem from STORAGE_WORDS, such as `pricing_schedule.v3`."""
    ws = rng.sample(STORAGE_WORDS, n or rng.randint(1, 2))
    stem = rng.choice(["_", ".", ""]).join(ws)
    return stem + rng.choice(["", "", f"_{rng.randint(2019, 2026)}{rng.randint(1, 12):02d}{rng.randint(1, 28):02d}",
                              f".v{rng.randint(2, 9)}", f"_rev{rng.choice('ABCDE')}"])


def storage_file(rng):
    """(filename, bytes, content type) of a small file for the file-storage
    applications: formats a_file does not make, filled from STORAGE_WORDS."""
    kind = rng.choice(["log", "yaml", "svg", "tsv", "gif", "ini", "dat"])
    stem = storage_slug(rng)
    w = lambda: rng.choice(STORAGE_WORDS)  # noqa: E731
    if kind == "log":
        lines = [f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z "
                 f"{rng.choice(['INFO', 'WARN', 'DEBUG'])} {w()}: {w()} {w()} took {rng.randint(1, 9999)}ms" for _ in range(rng.randint(5, 80))]
        return stem + ".log", ("\n".join(lines) + "\n").encode(), "text/plain"
    if kind == "yaml":
        body = "".join(f"{w()}:\n  {w()}: {rng.randint(0, 500)}\n  {w()}: {w()}\n" for _ in range(rng.randint(2, 12)))
        return stem + ".yaml", body.encode(), "application/yaml"
    if kind == "svg":
        shapes = "".join(f'<circle cx="{rng.randint(0, 200)}" cy="{rng.randint(0, 200)}" r="{rng.randint(2, 40)}" fill="#{rng.randrange(1 << 24):06x}"/>'
                         for _ in range(rng.randint(1, 20)))
        return stem + ".svg", f'<svg xmlns="http://www.w3.org/2000/svg" width="200" height="200">{shapes}</svg>'.encode(), "image/svg+xml"
    if kind == "tsv":
        rows = ["\t".join([w(), str(rng.randint(1, 99)), f"{rng.uniform(0, 999):.2f}"]) for _ in range(rng.randint(3, 60))]
        return stem + ".tsv", ("item\tcount\tprice\n" + "\n".join(rows) + "\n").encode(), "text/tab-separated-values"
    if kind == "gif":
        return stem + ".gif", b"GIF89a" + rng.randbytes(rng.randint(2_000, 150_000)) + b"\x3b", "image/gif"
    if kind == "ini":
        body = "".join(f"[{w()}]\n{w()} = {rng.choice(['true', 'false', str(rng.randint(0, 65535))])}\n" for _ in range(rng.randint(2, 10)))
        return stem + ".ini", body.encode(), "text/plain"
    return stem + ".dat", rng.randbytes(rng.randint(64, 8192)), "application/octet-stream"

def password(rng):
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(12, 20))) + rng.choice(["!", "#", "-", "_", ".", "2"])


def wrong_password(rng, real):
    r = rng.random()
    if r < 0.4:
        return real[:-1]
    if r < 0.6:
        return real.upper()
    if r < 0.8:
        return real + "1"
    return password(rng)


def make_rng(seed):
    return random.Random(seed)
