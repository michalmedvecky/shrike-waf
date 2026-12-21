"""Generated files of common binary formats, for the `uploads` hard negatives (hardneg.py).

Every file is built here from a seeded generator: no sample file, no
captured byte. The formats follow their specifications closely enough that
ordinary readers open them, because the model reads the bytes: a header, a
table and a compressed stream, not a magic number in front of noise. The
pictures are smooth gradients with noise, and the JPEG scans are
Huffman-coded coefficients, so the compressed parts have the byte
statistics of real ones.

The generators use integer draws only, so a seed gives the same content on
every machine. The deflate streams come from the zlib library, whose other
builds (zlib-ng) may choose other, equally valid bytes; the ingest report
records the library's version.
"""

import io
import re
import struct
import zipfile
import zlib

FORMATS = ("png", "jpeg", "gif", "pdf", "zip", "docx", "xlsx", "gzip", "mp3", "mp4", "sqlite", "blob")
MEDIA_TYPES = {
    "png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif", "pdf": "application/pdf",
    "zip": "application/zip", "gzip": "application/gzip", "mp3": "audio/mpeg", "mp4": "video/mp4",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "sqlite": "application/vnd.sqlite3", "blob": "application/octet-stream"}
EXTENSIONS = {"jpeg": "jpg", "gzip": "gz", "sqlite": "db", "blob": "bin"}


def _text(rng, words, n):
    return " ".join(rng.choice(words) for _ in range(n))


def _pixels(rng, w, h, channels):
    """Rows of a smooth gradient with noise, channels bytes a pixel."""
    base = [rng.randrange(40, 200) for _ in range(channels)]
    dx = [rng.randrange(-200, 200) for _ in range(channels)]
    dy = [rng.randrange(-200, 200) for _ in range(channels)]
    mask = rng.choice((0, 1, 3, 7, 15))
    rows = []
    for y in range(h):
        noise = rng.randbytes(w * channels)
        rows.append(bytes((base[i % channels] + dx[i % channels] * (i // channels) // w + dy[i % channels] * y // h
                           + (n & mask)) & 255 for i, n in enumerate(noise)))
    return rows


def png(rng, words):
    """PNG (ISO/IEC 15948): grey, RGB, palette or RGBA, with filters and the usual ancillary chunks."""
    colour, channels = rng.choice(((0, 1), (2, 3), (3, 1), (6, 4)))
    w, h = rng.randrange(8, 120), rng.randrange(8, 90)

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    out = [b"\x89PNG\r\n\x1a\n", chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, colour, 0, 0, 0))]
    if rng.random() < 0.5:
        out.append(chunk(b"sRGB", b"\0") + chunk(b"gAMA", struct.pack(">I", 45455)))
    if rng.random() < 0.5:
        out.append(chunk(b"pHYs", struct.pack(">IIB", *[rng.choice((2835, 3780, 5669, 11811))] * 2, 1)))
    if rng.random() < 0.3:
        out.append(chunk(b"tEXt", b"Title\0" + _text(rng, words, 3).encode()))
    if colour == 3:
        out.append(chunk(b"PLTE", rng.randbytes(768)))
    raw, prev = bytearray(), bytes(w * channels)
    for row in _pixels(rng, w, h, channels):
        f = rng.choice((0, 1, 2)) if colour != 3 else 0
        left = bytes(channels) + row[:-channels]
        raw.append(f)
        raw += row if f == 0 else bytes((a - b) & 255 for a, b in zip(row, left if f == 1 else prev))
        prev = row
    data = zlib.compress(bytes(raw), rng.choice((1, 6, 9)))
    step = rng.choice((8192, 32768))
    out += [chunk(b"IDAT", data[i:i + step]) for i in range(0, len(data), step)]
    return b"".join(out) + chunk(b"IEND", b"")


# The example tables of ITU-T T.81, annex K.1 and K.3: what most encoders write.
_QUANT = (16, 11, 12, 14, 12, 10, 16, 14, 13, 14, 18, 17, 16, 19, 24, 40, 26, 24, 22, 22, 24, 49, 35, 37, 29, 40, 58,
          51, 61, 60, 57, 51, 56, 55, 64, 72, 92, 78, 64, 68, 87, 69, 55, 56, 80, 109, 81, 87, 95, 98, 103, 104, 103,
          62, 77, 113, 121, 112, 100, 120, 92, 101, 103, 99)
_DC = (bytes((0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0)), bytes(range(12)))
_AC = (bytes((0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7D)), bytes.fromhex(
    "01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738"
    "393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5"
    "a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9fa"))


def _codes(table):
    """symbol -> (code, length) of a JPEG Huffman table (T.81, annex C)."""
    counts, symbols = table
    out, code, k = {}, 0, 0
    for length, n in enumerate(counts, 1):
        for _ in range(n):
            out[symbols[k]] = (code, length)
            code, k = code + 1, k + 1
        code <<= 1
    return out


_DC_CODES, _AC_CODES = _codes(_DC), _codes(_AC)


def jpeg(rng, words):
    """Baseline JPEG (ITU-T T.81): the scan is Huffman-coded coefficients drawn like a photograph's."""
    w, h, grey = 8 * rng.randrange(4, 50), 8 * rng.randrange(4, 40), rng.random() < 0.15
    scale = rng.randrange(10, 150)

    def seg(marker, data):
        return b"\xff" + bytes([marker]) + struct.pack(">H", len(data) + 2) + data

    out = [b"\xff\xd8"]
    if rng.random() < 0.7:
        out.append(seg(0xE0, b"JFIF\0\x01" + rng.choice((b"\1", b"\2")) + b"\1"
                       + struct.pack(">HH", *[rng.choice((72, 96, 300))] * 2) + b"\0\0"))
    if rng.random() < 0.5:
        # A minimal Exif block: one ASCII tag (ImageDescription).
        text = _text(rng, words, 4).encode() + b"\0"
        out.append(seg(0xE1, b"Exif\0\0MM\0*\0\0\0\x08\0\x01\x01\x0e\0\x02" + struct.pack(">II", len(text), 26)
                       + b"\0\0\0\0" + text))
    quant = bytes(max(1, min(255, q * scale // 100)) for q in _QUANT)
    parts = 1 if grey else 3
    out.append(seg(0xDB, b"\0" + quant))
    out.append(seg(0xC0, struct.pack(">BHHB", 8, h, w, parts) + b"".join(bytes((i + 1, 0x11, 0)) for i in range(parts))))
    out.append(seg(0xC4, b"\0" + _DC[0] + _DC[1]) + seg(0xC4, b"\x10" + _AC[0] + _AC[1]))
    out.append(seg(0xDA, bytes([parts]) + b"".join(bytes((i + 1, 0)) for i in range(parts)) + b"\0\x3f\0"))
    bits, size = 1, 0  # a leading 1 keeps the zero bits

    def put(symbol, codes, v=0):
        nonlocal bits, size
        code, n = codes[symbol]
        extra = symbol & 15
        bits = (bits << n | code) << extra | (v if v >= 0 else v + (1 << extra) - 1)
        size += n + extra

    scan = bytearray()
    busy = rng.randrange(2, 14)
    for _ in range(w * h // 64 * parts):
        v = rng.randrange(-60, 61) >> rng.randrange(0, 6)
        put(abs(v).bit_length(), _DC_CODES, v)
        k = 1
        for _ in range(rng.randrange(0, busy)):
            run = rng.choice((0, 0, 0, 1, 1, 2, 4))
            if k + run > 63:
                break
            v = rng.choice((-1, 1)) * (1 + (rng.randrange(1, 64) >> min(6, rng.randrange(2, 7) + k // 8)))
            put(run << 4 | abs(v).bit_length(), _AC_CODES, v)
            k += run + 1
        if k <= 63:
            put(0, _AC_CODES)
        if size >= 2048:
            keep = size % 8
            scan += (bits >> keep).to_bytes(size // 8 + 1, "big")[1:]
            bits, size = 1 << keep | bits & ((1 << keep) - 1), keep
    pad = -size % 8
    scan += ((bits << pad) | (1 << pad) - 1).to_bytes((size + pad) // 8 + 1, "big")[1:]
    return b"".join(out) + bytes(scan).replace(b"\xff", b"\xff\0") + b"\xff\xd9"


def gif(rng, _words):
    """GIF89a with a 256-colour table and LZW-coded pixels."""
    w, h = rng.randrange(8, 100), rng.randrange(8, 80)
    data = b"".join(_pixels(rng, w, h, 1))
    table, width, prefix = {bytes([i]): i for i in range(256)}, 9, b""
    acc, n, out = 256, 9, bytearray()  # starts with the clear code

    def emit(code):
        nonlocal acc, n
        acc |= code << n
        n += width
        while n >= 8:
            out.append(acc & 255)
            acc, n = acc >> 8, n - 8

    for b in data:
        cur = prefix + bytes([b])
        if cur in table:
            prefix = cur
            continue
        emit(table[prefix])
        if len(table) + 2 < 4096:
            table[cur] = len(table) + 2
            if len(table) + 1 > 1 << width and width < 12:
                width += 1
        else:
            emit(256)
            table, width = {bytes([i]): i for i in range(256)}, 9
        prefix = bytes([b])
    emit(table[prefix])
    emit(257)
    out.append(acc & 255)
    blocks = b"".join(bytes([len(out[i:i + 255])]) + out[i:i + 255] for i in range(0, len(out), 255))
    return (b"GIF89a" + struct.pack("<HH", w, h) + b"\xf7\0\0" + rng.randbytes(768) + b"\x2c\0\0\0\0"
            + struct.pack("<HH", w, h) + b"\0\x08" + blocks + b"\0\x3b")


def pdf(rng, words):
    """PDF 1.4 to 1.7: pages with deflated content streams, optional images, and a cross-reference table.

    The layout varies as between real writers: spacing, the order of the keys and of the objects, font names.
    """
    sep, gap = rng.choice((("", ""), (" ", " "), ("\n", " ")))
    font = rng.choice(("F", "TT", "R", "f-0-", "Font")) + str(rng.randrange(2, 30))

    def dictionary(*pairs):
        pairs = rng.sample(pairs, len(pairs))
        return "<<" + sep + sep.join(f"/{k}{'' if not gap and v[0] in '/[<(' else ' '}{v}" for k, v in pairs) + sep + ">>"

    def stream(data, *pairs):
        z = zlib.compress(data, rng.choice((1, 6, 9)))
        head = dictionary(("Length", str(len(z))), ("Filter", "/FlateDecode"), *pairs)
        return head.encode() + b"\nstream\n" + z + b"\nendstream"

    pages = rng.randrange(1, 5)
    names = ["catalog", "tree", "font", "info"] + [f"{k}{i}" for i in range(pages) for k in ("page", "text", "image")]
    # Most writers put the streams first and the catalogue last.
    rank = {"text": 0, "image": 1, "page": 2, "font": 3, "tree": 4, "catalog": 5, "info": 6}
    if rng.random() < 0.7:
        names.sort(key=lambda n: (rank[n.rstrip("0123456789")], n))
    else:
        rng.shuffle(names)
    number = {n: i for i, n in enumerate(names, 1)}

    def ref(n):
        return f"{number[n]} 0 R"

    box = rng.choice(("[0 0 595 842]", "[0 0 595.28 841.89]", "[0 0 612.0 792.0]", "[0 0 842 595]", "[0 0 420.9 595.3]"))
    made = {"catalog": dictionary(("Type", "/Catalog"), ("Pages", ref("tree")), ("Lang", "(en)")),
            "tree": dictionary(("Type", "/Pages"), ("Count", str(pages)),
                               ("Kids", "[ " + " ".join(ref(f"page{i}") for i in range(pages)) + " ]")),
            "font": dictionary(("Type", "/Font"), ("Subtype", "/TrueType"), ("Encoding", "/WinAnsiEncoding"),
                               ("BaseFont", rng.choice(("/Arial", "/Georgia", "/Verdana", "/Calibri")))),
            "info": dictionary(("Title", f"({_text(rng, words, 3)})"),
                               ("Producer", f"({rng.choice(words)} writer {rng.randrange(1, 9)}.{rng.randrange(10)})"),
                               ("CreationDate", f"(D:2026{rng.randrange(1, 13):02d}{rng.randrange(1, 29):02d}120000Z)"))}
    for i in range(pages):
        lines = "".join(f"({_text(rng, words, rng.randrange(4, 12)).capitalize()} {rng.randrange(1000)}.) Tj T*\n"
                        for _ in range(rng.randrange(5, 45)))
        size = rng.randrange(9, 13)
        made[f"text{i}"] = stream(f"BT /{font} {size} Tf {size + 3} TL 1 0 0 1 56 780 Tm\n{lines}ET".encode())
        w, h = rng.randrange(8, 60), rng.randrange(8, 50)
        made[f"image{i}"] = stream(b"".join(_pixels(rng, w, h, 3)), ("Type", "/XObject"), ("Subtype", "/Image"),
                                   ("Width", str(w)), ("Height", str(h)), ("ColorSpace", "/DeviceRGB"),
                                   ("BitsPerComponent", "8"))
        use = dictionary(("Font", dictionary((font, ref("font")))), ("XObject", dictionary(("Im1", ref(f"image{i}")))))
        made[f"page{i}"] = dictionary(("Type", "/Page"), ("Parent", ref("tree")), ("MediaBox", box), ("Resources", use),
                                      ("Contents", ref(f"text{i}")), ("Rotate", "0"))
    out, at = bytearray(b"%%PDF-1.%d\n%%\xe2\xe3\xcf\xd3\n" % rng.randrange(4, 8)), []
    for i, n in enumerate(names, 1):
        at.append(len(out))
        o = made[n]
        out += b"%d 0 obj\n" % i + (o.encode() if isinstance(o, str) else o) + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(names) + 1) + b"".join(b"%010d 00000 n \n" % a for a in at)
    trailer = dictionary(("Size", str(len(names) + 1)), ("Root", ref("catalog")), ("Info", ref("info")))
    return bytes(out) + f"trailer\n{trailer}\nstartxref\n{xref}\n%%EOF\n".encode()


def _zip(rng, members):
    buf = io.BytesIO()
    date = (2026, rng.randrange(1, 13), rng.randrange(1, 29), rng.randrange(24), rng.randrange(60), 0)
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members:
            info = zipfile.ZipInfo(name, date)
            info.create_system = 3
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()


def zip_(rng, words):
    return _zip(rng, [(f"{rng.choice(words)}/{rng.choice(words)}-{i}.{rng.choice(('txt', 'csv', 'md'))}",
                       "\n".join(_text(rng, words, 9) for _ in range(rng.randrange(3, 90))))
                      for i in range(rng.randrange(1, 7))])


_OOXML = "http://schemas.openxmlformats.org/"
_XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'


def _ooxml(rng, main, main_type, body, words):
    folder = main.split("/")[0]
    return _zip(rng, [
        ("[Content_Types].xml", f'{_XML}<Types xmlns="{_OOXML}package/2006/content-types"><Default Extension="rels" '
         'ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" '
         f'ContentType="application/xml"/><Override PartName="/{main}" ContentType="{main_type}"/></Types>'),
        ("_rels/.rels", f'{_XML}<Relationships xmlns="{_OOXML}package/2006/relationships"><Relationship Id="rId1" '
         f'Type="{_OOXML}officeDocument/2006/relationships/officeDocument" Target="{main}"/></Relationships>'),
        (main, _XML + body),
        (f"{folder}/media/image1.png", png(rng, words))])


def docx(rng, words):
    paras = "".join(f"<w:p><w:r><w:t>{_text(rng, words, rng.randrange(5, 30))}</w:t></w:r></w:p>"
                    for _ in range(rng.randrange(3, 60)))
    return _ooxml(rng, "word/document.xml", MEDIA_TYPES["docx"] + ".main+xml",
                  f'<w:document xmlns:w="{_OOXML}wordprocessingml/2006/main"><w:body>{paras}</w:body></w:document>',
                  words)


def xlsx(rng, words):
    rows = "".join(f'<row r="{r}">' + "".join(f'<c r="{c}{r}"><v>{rng.randrange(10 ** 5)}</v></c>' for c in "ABCDE")
                   + "</row>" for r in range(1, rng.randrange(5, 120)))
    return _ooxml(rng, "xl/workbook.xml", MEDIA_TYPES["xlsx"] + ".main+xml",
                  f'<worksheet xmlns="{_OOXML}spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>', words)


def gzip_(rng, words):
    """RFC 1952, with the file name most command-line tools write."""
    data = "\n".join(_text(rng, words, 12) + f" {rng.randrange(10 ** 6)}" for _ in range(rng.randrange(5, 400))).encode()
    z = zlib.compressobj(6, zlib.DEFLATED, -15)
    name = f"{rng.choice(words)}.{rng.choice(('log', 'csv', 'tar'))}".encode() + b"\0"
    return (b"\x1f\x8b\x08\x08" + struct.pack("<I", 1765400000 + rng.randrange(10 ** 6)) + b"\0\x03" + name
            + z.compress(data) + z.flush() + struct.pack("<II", zlib.crc32(data), len(data)))


def mp3(rng, words):
    """An ID3v2.3 title and MPEG-1 layer III frames, 128 kbit/s at 44.1 kHz."""
    title = b"\0" + _text(rng, words, 3).encode()
    frame = b"TIT2" + struct.pack(">I", len(title)) + b"\0\0" + title
    tag = b"ID3\3\0\0" + bytes((0, 0, len(frame) >> 7, len(frame) & 127)) + frame
    return tag + b"".join(b"\xff\xfb\x90\x64" + rng.randbytes(413) for _ in range(rng.randrange(4, 40)))


def mp4(rng, _words):
    """ISO base media boxes: ftyp, a movie header, and media data."""
    def box(kind, data):
        return struct.pack(">I", len(data) + 8) + kind + data

    when = 3_850_000_000 + rng.randrange(10 ** 6)
    mvhd = box(b"mvhd", struct.pack(">IIIII", 0, when, when, 1000, rng.randrange(10 ** 5)) + b"\0\1\0\0\1\0" + bytes(10)
               + struct.pack(">9I", 65536, 0, 0, 0, 65536, 0, 0, 0, 1 << 30) + bytes(24) + struct.pack(">I", 2))
    media = box(b"mdat", rng.randbytes(rng.randrange(900, 20000)))
    return box(b"ftyp", b"isom\0\0\2\0isomiso2avc1mp41") + (box(b"moov", mvhd) + media if rng.random() < 0.5
                                                            else media + box(b"moov", mvhd))


def sqlite(rng, words):
    """A database header page and leaf pages holding text rows (the layout of sqlite.org/fileformat)."""
    pages = rng.randrange(2, 7)
    head = (b"SQLite format 3\0" + struct.pack(">HBBBBBB", 1024, 1, 1, 0, 64, 32, 32)
            + struct.pack(">IIIIII", rng.randrange(1, 999), pages, 0, 0, 1, 4) + bytes(8) + struct.pack(">I", 1))
    out = head.ljust(100, b"\0") + b"\x0d" + bytes(1024 - 101)
    for _ in range(pages - 1):
        cells, at = b"", []
        while len(cells) < 700:
            text = _text(rng, words, rng.randrange(2, 8)).encode()[:50]
            cells = bytes((len(text) + 2, len(at) + 1, 2, 13 + 2 * len(text))) + text + cells
            at.append(1024 - len(cells))
        table = b"\x0d\0\0" + struct.pack(">HHB", len(at), 1024 - len(cells), 0) + struct.pack(f">{len(at)}H", *at)
        out += table + bytes(1024 - len(table) - len(cells)) + cells
    return out


def blob(rng, _words):
    """Bytes without a format: encrypted or already compressed data."""
    return (b"Salted__" if rng.random() < 0.2 else b"") + rng.randbytes(rng.choice((64, 300, 1200, 5000, 24000))
                                                                        + rng.randrange(64))


MAKE = {"png": png, "jpeg": jpeg, "gif": gif, "pdf": pdf, "zip": zip_, "docx": docx, "xlsx": xlsx, "gzip": gzip_,
        "mp3": mp3, "mp4": mp4, "sqlite": sqlite, "blob": blob}


# ------------------------------------------------------------------ text areas

def _png_text(data, text, end):
    body = b"tEXtComment\0" + text
    chunk = struct.pack(">I", len(body) - 4) + body + struct.pack(">I", zlib.crc32(body))
    at = len(data) - 12 if end else 33  # before IEND, or after IHDR
    return None if b"\0" in text else data[:at] + chunk + data[at:]


def _jpeg_text(data, text, end):
    at = len(data) - 2 if end else 2  # before EOI, or after SOI
    return data[:at] + b"\xff\xfe" + struct.pack(">H", len(text) + 2) + text + data[at:]


def _gif_text(data, text, end):
    # A comment is cut into blocks of 255 bytes: a longer text would be altered.
    at = len(data) - 1 if end else 13 + 768
    return None if len(text) > 255 else data[:at] + b"\x21\xfe" + bytes([len(text)]) + text + b"\0" + data[at:]


def _pdf_text(data, text, end):
    """An embedded text stream, uncompressed, as the first or last object; the cross-reference table follows."""
    xref = data.rindex(b"\nxref\n") + 1
    head, table = data[:xref], data[xref:]
    size = int(re.match(rb"xref\n0 (\d+)\n", table).group(1))
    obj = b"%d 0 obj\n<< /Type /EmbeddedFile /Length %d >>\nstream\n" % (size, len(text)) + text + b"\nendstream\nendobj\n"
    at = len(head) if end else head.index(b"\n", head.index(b"\n") + 1) + 1
    entries = [int(m) for m in re.findall(rb"(\d{10}) 00000 n \n", table)]
    moved = [e + len(obj) if e >= at else e for e in entries] + [at]
    trailer = table[table.index(b"trailer\n"):table.rindex(b"startxref\n")]
    trailer = re.sub(rb"/Size ?%d" % size, b"/Size %d" % (size + 1), trailer)
    return (head[:at] + obj + head[at:] + b"xref\n0 %d\n0000000000 65535 f \n" % (size + 1)
            + b"".join(b"%010d 00000 n \n" % m for m in moved) + trailer
            + b"startxref\n%d\n%%%%EOF\n" % (len(head) + len(obj)))


def _zip_text(data, text, end):
    if end:  # the archive comment
        return data[:-2] + struct.pack("<H", len(text)) + text
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as old, zipfile.ZipFile(buf, "w") as new:
        first = old.infolist()[0]
        info = zipfile.ZipInfo("summary.txt", first.date_time)
        info.create_system = 3
        new.writestr(info, text)  # stored, not compressed
        for m in old.infolist():
            new.writestr(m, old.read(m))
    return buf.getvalue()


def _gzip_text(data, text, _end):
    if b"\0" in text:
        return None
    name = data.index(b"\0", 10) + 1
    return data[:3] + bytes([data[3] | 16]) + data[4:name] + text + b"\0" + data[name:]


def _mp3_text(data, text, _end):
    body = b"\0eng\0" + text
    size = (data[8] << 7 | data[9]) + 10 + len(body)
    if b"\0" in text:
        return None
    frame = b"COMM" + struct.pack(">I", len(body)) + b"\0\0" + body
    return data[:6] + bytes((0, size >> 14 & 127, size >> 7 & 127, size & 127)) + frame + data[10:]


def _mp4_text(data, text, end):
    box = struct.pack(">I", len(text) + 8) + b"free" + text
    at = len(data) if end else int.from_bytes(data[:4], "big")
    return data[:at] + box + data[at:]


def _sqlite_text(data, text, _end):
    # The unallocated space of page 1, where a deleted row's text stays.
    return None if len(text) > 900 else data[:1024 - len(text)] + text + data[1024:]


TEXT_AREAS = {"png": _png_text, "jpeg": _jpeg_text, "gif": _gif_text, "pdf": _pdf_text, "zip": _zip_text,
              "docx": _zip_text, "xlsx": _zip_text, "gzip": _gzip_text, "mp3": _mp3_text, "mp4": _mp4_text,
              "sqlite": _sqlite_text}


def with_text(kind, data, text, end=False):
    """The file with text, byte for byte, in a text area its format has: a comment, a tag, a stored member.

    end: the area near the end of the file, where the format has two. None when the format has no area that can
    hold this text unaltered.
    """
    area = TEXT_AREAS.get(kind)
    return area(data, text, end) if area else None


def grow(rng, kind, data, size):
    """The file made at least size bytes long with media data the format allows; None for the other formats."""
    more = max(0, size - len(data))
    if kind == "mp4":
        return data + struct.pack(">I", more + 8) + b"mdat" + rng.randbytes(more)
    if kind == "mp3":
        return data + b"".join(b"\xff\xfb\x90\x64" + rng.randbytes(413) for _ in range(more // 417 + 1))
    return data + rng.randbytes(more) if kind == "blob" else None
