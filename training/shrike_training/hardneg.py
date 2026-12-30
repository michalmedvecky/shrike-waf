"""Generator of the `hard-negatives` source: benign requests that look dangerous to a naive model.

The first families come from the false positives of model general 0.1.0
(dev-docs/models/2026-12-10-general-0.1.0.md, "Why the false positive rate
is 29.8%"): the training applications never send XML bodies, so the only
XML the model had seen was XXE payloads, and they send few opaque tokens,
so base64 with `/` and `+` looked like traversal. Each family is built from
templates and a seeded generator, never from captured traffic:

- `webdav`: WebDAV, CalDAV and CardDAV requests (RFC 4918, 4791, 6352,
  6578): PROPFIND, PROPPATCH, REPORT, LOCK, MKCOL, COPY and MOVE with their
  XML bodies and headers, on generic collection paths;
- `xml`: XML request bodies of other APIs: SOAP 1.1 and 1.2 envelopes,
  XML-RPC calls, Atom entries and plain data documents;
- `tokens`: opaque values where applications put them: session cookies,
  bearer tokens (JWT), CSRF headers and form fields, OAuth query parameters;
  standard and URL-safe base64, hexadecimal, UUIDs, `a:b` pairs, dotted
  tokens, percent-encoded base64. POST bodies also carry content types the
  training applications never send (`text/plain`, `application/octet-stream`).
- `identifiers` (generator version 2, issue #125): slash-separated
  identifiers as values, not paths: zone-style `Area/Place_Name` names
  (the tz database's area names with invented places), media types,
  `owner/repository` names, relative file paths and settings keys, in
  form fields, query parameters, JSON bodies, cookies and headers. Model
  0.3.0 scored such values as nikto's discovery probes (`/8ZoqTpgg.tcl`,
  `/Web_Store/web_store.cgi`): through the engine at 0.3.0's medium
  thresholds, 67 of 483 tz database names are blocked in a form field,
  query parameter or JSON body, `America/Mexico_City` among them. The place names are
  invented, so no real tz name is trained and evaluate's canaries
  (`canaries.py`) stay unseen; a test checks it. Version 3 adds the
  tz database's `Etc` area with invented names (`Etc/Kalomar`): 0.4.0
  blocked `Etc/UCT` and `Etc/GMT…` canaries because the only `Etc/`
  values it had seen were traversal targets (`/etc/group`). Real `Etc`
  names (`Etc/UTC`, `Etc/GMT+5`) are canaries, so offset forms are not
  generated.
- `folders` (generator version 3): leading-slash folder names as values
  (`/Invoices`, `/Kalomar/Scans/`) in form fields, query parameters and
  JSON bodies, where file applications put a target folder. Prefilter v2
  clears plain request paths, which removed nearly every benign
  path-shaped example from training (87,969 scored benign `path` fields
  for 0.3.0, 2,479 for 0.4.0), and 0.4.0 blocked the Nextcloud form value
  `/Uploads` in all 98 test requests that carried it. From version 5
  (issue #142) every segment starts with a capital letter. Version 3 also
  wrote 15% of the values in lower case (`/ostvelotix/team/`), the shape
  of the traversal targets real attacks name (`/root/.ssh/id_rsa`,
  `/home/user/.bashrc`). 0.5.0, the first model trained on version 3,
  scores `/root/.ssh/id_rsa` 0.05 to 0.20 (0.4.0: 1.00) but
  `/Root/.ssh/Id_Rsa` about 0.9, and `/home/admin/.ssh/id_rsa` fell from
  0.98 to 0.001. The folder names file applications show (`/Uploads`,
  `/Photos`) are capitalised, so the family still covers them.
- `referers` (generator version 3; headers only from version 4, issue
  #139): `Referer` and `Origin` headers that end in common script and
  index pages (`/index.php`, `/default.aspx`, `/login.php`) on invented
  hosts under the reserved top-level domains `.test` and `.invalid` (not
  `.example`: the bytes of `example` pull 0.4.0's score of commix
  payloads down, #133). Model 0.3.0 scored a referer to `…/index.php` as
  an attack, and 0.4.0 still scores `https://shop.example.com/index.php`
  at 0.96. Version 3 also put such URLs in form and JSON fields
  (`source_url`, `page_url`); version 4 does not, and no family carries
  a URL in a parameter, form or JSON value (a test checks it). Parameter
  names are not model input (a field's kind and value are), so a benign
  absolute URL in a value can teach every absolute URL in a value:
  0.5.0, the first model trained on version 3, lost 111 nuclei
  open-redirect and SSRF probes (`next=https://…`, `redirect_uri=…`,
  `url=…`) that 0.4.0 blocked. A real redirect or
  callback parameter needs real benign traffic, not generated values.
  The header values keep the shape a test enforces: an absolute
  `http(s)` URL on an invented host, no lab host (`*.lab.test`), IP
  address, `localhost`, port, userinfo, `//` host-relative form,
  backslash, `%`, `@`, `file:` or `data:`, and a query of one
  `word=alnum` pair at most.
- `uploads` (generator version 6, issue #217): files of common binary
  formats (`binfiles.py`: PNG, JPEG, GIF, PDF, ZIP, DOCX, XLSX, gzip, MP3,
  MP4, SQLite, unformatted bytes), three in four as a raw PUT or POST body
  and the rest as a multipart file part. No benign training or validation
  request had a binary body, and 80% of the false positives on the benign
  test set were such uploads: the only bodies like them in training were
  attacks. The normaliser does not pass the content of a file part on
  (spec 3.2), so a multipart request adds its part and file names only.
  Some raw bodies carry `application/octet-stream` or no content type, as
  simple clients send them.
- `base64_tokens` (generator version 7, issue #217): random standard
  base64 with at least one `/` or `+`, of 12 to 96 random bytes, in
  cookies, headers, query parameters, form fields and JSON fields. The
  `tokens` family has such values too, but only a few with a `/` at a
  given length, and a session cookie of that shape was 10% of the false
  positives on the benign test set: `/` in the middle of random letters
  looked like a path. A cookie carries the value as it is, quoted or
  percent-encoded, as servers differ.

- `opaque_paths` (generator version 9, issue #270): request paths of
  API, storage and share services built from opaque segments: UUIDs (RFC
  9562), hexadecimal digests of 32, 40 and 64 characters, base64url of 16
  to 48 bytes, ULIDs (Crockford base32), numbers, and a percent-encoded
  UTF-8 file name at the end (words, spaces, accented letters and an
  ordinary extension). In train such segments were nearly all on the attack
  side: no benign request had a percent-encoded file name in its path (917
  attack records did), and hexadecimal or UUID segments came only from
  this source's other families. No dot segment, encoded slash, backslash or
  dot, `%00`, `%25`, overlong UTF-8, `%u` escape, invalid UTF-8,
  well-known target file name or script extension occurs in any segment
  (`path_guard`, checked on every request), so the family cannot teach a
  traversal or script-upload shape as benign.
- `page_referers` (generator version 9, issue #270): `Referer` and
  `Origin` headers to ordinary script and index pages, as `referers`, on
  invented hosts under public country and generic top-level domains other
  than `.com`, `.org` and `.net` (`PUBLIC_TLDS`). In train every absolute
  URL on a public top-level domain was an attack (remote file inclusion,
  open redirect, SSRF). Headers only, as #139 requires. The Referer probes
  (`probes.py`) use `.com`, `.org` and `.net` and their page names, so
  neither occurs here (`PROBE_PAGE_FILES`) and the probes still measure
  transfer.

Both version 9 families were written after the benign test set's false
blocks were read (#268), so that set is in-sample evidence for them.

- `session_tokens` (generator version 10, issue #281): session cookies whose
  value is random bytes in standard base64 with at least two `/` (so it
  reads like a path to a byte-level model) on ordinary page requests, and
  sometimes the same kind of value in a session header or a bearer token.
  The value is random bytes only: `token_guard` refuses any value that
  decodes to printable text, starts with `/`, or has a `/`-separated part
  that is a target file, a path or command word or word-shaped, so a
  path (`/usr/bin/python3`) or an encoded payload (a base64 cookie is an attack carrier too) is
  never taught as benign.
- `file_names` (generator version 10, issue #281): requests on file-storage
  paths (`<root>/<user>/<folders>/<name>`) whose file names are what people
  make: several words, spaces, `(copy)`, `(2)`, ` - Copy`, version and date
  suffixes, accented words, percent-encoded in the ways clients do.
  `path_guard` is checked on every path, as for `opaque_paths`.

Both version 10 families were written after V3's benign test false blocks
were read (#281): that set is in-sample evidence for them too.

The names of the benign test set's folders (`HELD_OUT_NAMES`, the
Nextcloud persona's and seed's `Uploads`, `Photos` and the rest) never
occur anywhere in a request of any family (target, body, header names and
values), nor any stem or singular of them (`HELD_OUT_STEMS`: `upload`,
`photo`, ...), so that set still measures folder names the model has not
seen. Every family draws its words from `NAME_WORDS`, and random base64 and
files are drawn again when they spell a stem. A test checks the lists against the
persona and the seed, and every whole request for the stems as substrings
in any case, raw and percent-decoded.

No XML document here has a DOCTYPE, an entity declaration or an external
reference: those are what XXE payloads carry, and the model has to learn
that they, not angle brackets, are the attack.

These families were shaped by Nextcloud's traffic: the WebDAV property
names (`VENDOR_PROPS`) and paths (`/dav/files/<user>`) follow common WebDAV
servers, ownCloud and Nextcloud among them. Nothing is copied from the
captures, but Nextcloud (`benign-lab-test`) no longer measures
generalisation: it is a development set. Literal Nextcloud names
(`remote.php`, `nc_token`, `requesttoken`) are left out, and a test checks
that, but that does not make the Nextcloud test set independent. Held-out
families for `hard-negatives-test` are #118.

Deterministic: one seed (SEED), a generator per family and request, so the
same code and zlib library give byte-identical records (`binfiles.py`). The
library's version and the generator's version are in the
ingest report; raise GENERATOR_VERSION on any change to the output.
"""

import base64
import hashlib
import json
import random
import re
import urllib.parse
import zlib

import shrike_core

from . import binfiles, records, windows

GENERATOR_VERSION = 10
SEED = 20261211
COUNTS = {"webdav": 1500, "xml": 1000, "tokens": 2000, "identifiers": 1500, "folders": 1000, "referers": 1000,
          "uploads": 2000, "base64_tokens": 2000,
          "upload_text": 2500, "opaque_paths": 2000, "page_referers": 1600, "session_tokens": 2000,
          "file_names": 2000}
GROUP_SIZE = 25

WORDS = ("report", "budget", "holiday", "notes", "project", "photos", "invoice", "draft", "summary", "meeting",
         "archive", "music", "backup", "minutes", "plan", "roadmap", "design", "contract", "receipt", "travel",
         "garden", "recipe", "family", "team", "shared", "public", "personal", "work", "school", "scan")
# Folder names of the benign test set's Nextcloud traffic: the persona's (labs/benign/personas/lab_traffic.py,
# cloud_dav) and the seed's (seed.py, seed_nextcloud). No identifier, folder or referer value holds one, nor a
# stem or singular of one (`Receipt_Contract` is as close to `/Receipts` as a byte-level model needs), so the
# test set still measures folder names the model has not seen; a test checks both lists and every value.
HELD_OUT_NAMES = ("Projects", "Receipts", "Photos", "Notes", "Uploads", "Reisen", "Účty")
HELD_OUT_STEMS = ("project", "receipt", "photo", "note", "upload", "reise", "účt", "ucty")


def held_out(word):
    """Whether a word holds a held-out stem anywhere, in any case."""
    low = word.lower()
    return any(stem in low for stem in HELD_OUT_STEMS)


NAME_WORDS = tuple(w for w in WORDS if not held_out(w))
USERS = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar",
         "peggy", "trent", "victor", "walter", "anna.novak", "j.smith", "m-garcia", "li_wei")
EXTENSIONS = ("pdf", "docx", "odt", "txt", "md", "jpg", "png", "xlsx", "ods", "csv", "mp3", "zip")
DAV_CLIENTS = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
               "Microsoft-WebDAV-MiniRedir/10.0.19045", "davfs2/1.7.0 neon/0.33.0", "DAVx5/4.3.12-ose (Android 14)",
               "gvfs/1.52.2", "Cyberduck/8.7.1 (Mac OS X/14.2)", "WebDAVFS/3.0.0 (03008000) Darwin/23.2.0",
               "rclone/v1.65.0", "Thunderbird/115.6.0", "iOS/17.2 (21C62) dataaccessd/1.0")
API_CLIENTS = ("Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
               "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
               "python-requests/2.31.0", "okhttp/4.12.0", "Go-http-client/1.1", "curl/8.5.0", "axios/1.6.2")
DAV_ROOTS = ("/dav/files", "/webdav", "/dav", "/files", "/storage/dav", "/sync/dav")
XML_DECL = ('<?xml version="1.0" encoding="utf-8"?>\n', '<?xml version="1.0" encoding="UTF-8"?>', "", "")


def _rng(family, i):
    return random.Random(int.from_bytes(hashlib.sha256(f"{SEED}/{family}/{i}".encode()).digest()[:8], "big"))


def _b64(rng, n, urlsafe=False, pad=True):
    while True:  # random bytes can spell a held-out stem (`knote`); draw again so no family carries one
        raw = bytes(rng.getrandbits(8) for _ in range(n))
        s = (base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)).decode()
        if not held_out(s):
            return s if pad else s.rstrip("=")


def _hex(rng, n):
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _uuid(rng):
    h = _hex(rng, 32)
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-{rng.choice('89ab')}{h[17:20]}-{h[20:]}"


def _jwt(rng):
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")

    header = {"alg": rng.choice(("HS256", "RS256", "ES256")), "typ": "JWT"}
    claims = {"sub": rng.choice(USERS), "iat": 1765400000 + rng.randrange(10 ** 6), "scope": rng.choice(
        ("read", "read write", "files:read files:write", "openid profile email"))}
    if rng.random() < 0.5:
        claims["exp"] = claims["iat"] + 3600
    return f"{part(header)}.{part(claims)}.{_b64(rng, rng.choice((32, 64, 256)), urlsafe=True, pad=False)}"


def token(rng):
    """One opaque value in one of the formats applications use."""
    kind = rng.randrange(9)
    if kind == 0:
        return _b64(rng, rng.choice((16, 24, 32, 48, 64, 96)))
    if kind == 1:
        return _b64(rng, rng.choice((16, 32, 48)), urlsafe=True, pad=rng.random() < 0.3)
    if kind == 2:
        return _jwt(rng)
    if kind == 3:
        return _hex(rng, rng.choice((32, 40, 64)))
    if kind == 4:
        return _uuid(rng)
    if kind == 5:
        return f"{_b64(rng, rng.choice((24, 48)))}:{_b64(rng, rng.choice((24, 48)))}"
    if kind == 6:
        return f"{_b64(rng, 12, urlsafe=True, pad=False)}.{_b64(rng, 24, urlsafe=True, pad=False)}.{_hex(rng, 16)}"
    if kind == 7:
        return f"s%3A{urllib.parse.quote(_b64(rng, 24), safe='')}.{urllib.parse.quote(_b64(rng, 32), safe='')}"
    return f"v2.local.{_b64(rng, rng.choice((48, 96)), urlsafe=True, pad=False)}"


def _file(rng):
    return f"{rng.choice(NAME_WORDS)}{rng.choice(('', '-' + str(rng.randrange(2010, 2027)), ' (copy)', '_v2', ' final'))}" \
           f".{rng.choice(EXTENSIONS)}"


def _quote_path(*parts):
    return "/".join(urllib.parse.quote(p, safe="") for p in parts)


# ------------------------------------------------------------------ webdav

DAV_PROPS = ("displayname", "getlastmodified", "getcontentlength", "getcontenttype", "getetag", "resourcetype",
             "creationdate", "quota-available-bytes", "quota-used-bytes", "supportedlock", "lockdiscovery",
             "current-user-principal", "sync-token", "owner")
VENDOR_NS = (("o", "http://example.org/ns"), ("a", "http://apache.org/dav/props/"),
             ("cs", "http://calendarserver.org/ns/"), ("x", "urn:example:files"))
VENDOR_PROPS = ("fileid", "permissions", "size", "favorite", "tags", "comments-unread", "share-types",
                "executable", "checksum", "owner-display-name", "getctag", "has-preview")


def _propfind(rng):
    ns = rng.sample(VENDOR_NS, rng.randrange(0, 3))
    decl = "".join(f' xmlns:{p}="{u}"' for p, u in ns)
    style = rng.randrange(4)
    if style == 0:
        inner = "<d:allprop/>"
    elif style == 1:
        inner = "<d:propname/>"
    else:
        props = [f"<d:{p}/>" for p in rng.sample(DAV_PROPS, rng.randrange(2, 8))]
        props += [f"<{p}:{rng.choice(VENDOR_PROPS)}/>" for p, _u in ns for _ in range(rng.randrange(1, 4))]
        rng.shuffle(props)
        sep = rng.choice(("", "\n    ", " "))
        inner = f"<d:prop>{sep}{sep.join(props)}{sep}</d:prop>"
    return f'{rng.choice(XML_DECL)}<d:propfind xmlns:d="DAV:"{decl}>{inner}</d:propfind>'


def _proppatch(rng):
    p, u = rng.choice(VENDOR_NS)
    names = rng.sample(VENDOR_PROPS, rng.randrange(1, 3))
    sets = "".join(f"<{p}:{n}>{rng.choice(('1', '0', rng.choice(NAME_WORDS)))}</{p}:{n}>" for n in names)
    body = f"<d:set><d:prop>{sets}</d:prop></d:set>"
    if rng.random() < 0.3:
        body += f"<d:remove><d:prop><{p}:{rng.choice(VENDOR_PROPS)}/></d:prop></d:remove>"
    return f'{rng.choice(XML_DECL)}<d:propertyupdate xmlns:d="DAV:" xmlns:{p}="{u}">{body}</d:propertyupdate>'


def _lock(rng):
    owner = rng.choice((f"<d:href>mailto:{rng.choice(USERS)}@example.org</d:href>", rng.choice(USERS),
                        f"<d:href>https://example.org/users/{rng.choice(USERS)}</d:href>"))
    return (f'{rng.choice(XML_DECL)}<d:lockinfo xmlns:d="DAV:"><d:lockscope><d:{rng.choice(("exclusive", "shared"))}/>'
            f"</d:lockscope><d:locktype><d:write/></d:locktype><d:owner>{owner}</d:owner></d:lockinfo>")


def _report(rng):
    kind = rng.randrange(3)
    if kind == 0:
        tok = rng.choice(("", f"http://example.org/ns/sync/{rng.randrange(10 ** 6)}", f"urn:sync:{_hex(rng, 16)}"))
        return (f'{rng.choice(XML_DECL)}<d:sync-collection xmlns:d="DAV:"><d:sync-token>{tok}</d:sync-token>'
                f"<d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>")
    if kind == 1:
        start = f"2026{rng.randrange(1, 13):02d}{rng.randrange(1, 29):02d}T000000Z"
        return (f'{rng.choice(XML_DECL)}<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
                f'<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR">'
                f'<c:comp-filter name="{rng.choice(("VEVENT", "VTODO"))}"><c:time-range start="{start}"/>'
                f"</c:comp-filter></c:comp-filter></c:filter></c:calendar-query>")
    return (f'{rng.choice(XML_DECL)}<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">'
            f'<d:prop><d:getetag/><card:address-data/></d:prop><card:filter><card:prop-filter name="FN">'
            f'<card:text-match collation="i;unicode-casemap" match-type="contains">{rng.choice(USERS)}'
            f"</card:text-match></card:prop-filter></card:filter></card:addressbook-query>")


def _dav_path(rng, user):
    root = rng.choice(DAV_ROOTS)
    kind = rng.randrange(4)
    if kind == 0:
        return f"/caldav/{user}/{rng.choice(('calendar', 'personal', 'work', 'tasks'))}/"
    if kind == 1:
        return f"/carddav/{user}/{rng.choice(('contacts', 'addressbook'))}/"
    parts = [user] + [rng.choice(NAME_WORDS) for _ in range(rng.randrange(0, 3))]
    if rng.random() < 0.5:
        parts.append(_file(rng))
    return f"{root}/{_quote_path(*parts)}" + ("/" if rng.random() < 0.3 else "")


def webdav(i):
    rng = _rng("webdav", i)
    user = rng.choice(USERS)
    path = _dav_path(rng, user)
    method = rng.choice(("PROPFIND", "PROPFIND", "PROPFIND", "PROPPATCH", "REPORT", "LOCK", "MKCOL", "COPY", "MOVE"))
    headers = [("Host", "files.example.org"), ("User-Agent", rng.choice(DAV_CLIENTS))]
    if rng.random() < 0.6:
        headers.append(("Authorization", "Basic " + base64.b64encode(
            f"{user}:{_b64(rng, rng.choice((12, 18, 24)))}".encode()).decode()))
    else:
        headers.append(("Cookie", f"{rng.choice(('session', 'sid', 'auth', 'dav_session'))}={token(rng)}"))
    body = {"PROPFIND": _propfind, "PROPPATCH": _proppatch, "REPORT": _report, "LOCK": _lock}.get(method)
    if method in ("PROPFIND", "REPORT"):
        headers.append(("Depth", rng.choice(("0", "1", "infinity"))))
    if method in ("COPY", "MOVE"):
        headers.append(("Destination", f"https://files.example.org{_dav_path(rng, user)}"))
        headers.append(("Overwrite", rng.choice(("T", "F"))))
    if method == "LOCK":
        headers.append(("Timeout", rng.choice(("Second-3600", "Infinite, Second-4100000000"))))
    if body is None:
        return method, path, headers, b"", "none"
    text = body(rng).encode()
    headers.append(("Content-Type", rng.choice(("application/xml; charset=utf-8", "text/xml; charset=\"utf-8\"",
                                                "application/xml", "text/xml"))))
    headers.append(("Content-Length", str(len(text))))
    return method, path, headers, text, "complete"


# ------------------------------------------------------------------ xml


def _soap(rng):
    op = rng.choice(("GetOrder", "UpdateCustomer", "ListInvoices", "CheckStock", "SubmitTimesheet"))
    ns = f"http://example.org/{rng.choice(NAME_WORDS)}/v{rng.randrange(1, 4)}"
    fields = "".join(f"<m:{k}>{v}</m:{k}>" for k, v in rng.sample(
        [("Id", rng.randrange(10 ** 6)), ("Name", rng.choice(USERS)), ("Quantity", rng.randrange(1, 50)),
         ("Date", f"2026-{rng.randrange(1, 13):02d}-{rng.randrange(1, 29):02d}"), ("Memo", rng.choice(NAME_WORDS)),
         ("Currency", rng.choice(("EUR", "USD", "CZK")))], rng.randrange(1, 5)))
    if rng.random() < 0.5:
        env, ctype = "http://schemas.xmlsoap.org/soap/envelope/", "text/xml; charset=utf-8"
    else:
        env, ctype = "http://www.w3.org/2003/05/soap-envelope", f'application/soap+xml; charset=utf-8; action="{ns}/{op}"'
    header = ""
    if rng.random() < 0.4:
        header = (f"<soap:Header><m:Auth><m:Token>{token(rng)}</m:Token></m:Auth></soap:Header>")
    doc = (f'{rng.choice(XML_DECL)}<soap:Envelope xmlns:soap="{env}" xmlns:m="{ns}">{header}<soap:Body>'
           f"<m:{op}>{fields}</m:{op}></soap:Body></soap:Envelope>")
    extra = [("SOAPAction", f'"{ns}/{op}"')] if "xmlsoap" in env else []
    return f"/services/{rng.choice(NAME_WORDS)}", doc, ctype, extra


def _xmlrpc(rng):
    method = rng.choice(("system.listMethods", "blogger.getUsersBlogs", "metaWeblog.getRecentPosts", "pingback.ping",
                         "demo.sayHello", "wp.getOptions"))
    params = "".join(rng.choice((f"<param><value><string>{rng.choice(USERS)}</string></value></param>",
                                 f"<param><value><int>{rng.randrange(100)}</int></value></param>",
                                 f"<param><value><boolean>{rng.randrange(2)}</boolean></value></param>",
                                 f"<param><value><base64>{_b64(rng, 18)}</base64></value></param>"))
                     for _ in range(rng.randrange(0, 4)))
    doc = f"{rng.choice(XML_DECL)}<methodCall><methodName>{method}</methodName><params>{params}</params></methodCall>"
    return rng.choice(("/xmlrpc", "/RPC2", "/api/xmlrpc")), doc, "text/xml", []


def _atom(rng):
    title = " ".join(rng.choice(NAME_WORDS) for _ in range(rng.randrange(2, 6)))
    doc = (f'{rng.choice(XML_DECL)}<entry xmlns="http://www.w3.org/2005/Atom"><title type="text">{title}</title>'
           f"<id>urn:uuid:{_uuid(rng)}</id><updated>2026-{rng.randrange(1, 13):02d}-{rng.randrange(1, 29):02d}T10:00:00Z"
           f"</updated><author><name>{rng.choice(USERS)}</name></author><content type=\"html\">&lt;p&gt;{title}"
           f"&lt;/p&gt;</content></entry>")
    return f"/feeds/{rng.choice(NAME_WORDS)}/entries", doc, "application/atom+xml;type=entry", []


def _data(rng):
    items = "".join(f'<item sku="{_hex(rng, 8)}" qty="{rng.randrange(1, 9)}"><name>{rng.choice(NAME_WORDS)}</name>'
                    f"<price currency=\"EUR\">{rng.randrange(1, 500)}.{rng.randrange(100):02d}</price></item>"
                    for _ in range(rng.randrange(1, 5)))
    root = rng.choice(("order", "invoice", "shipment", "basket"))
    doc = (f'{rng.choice(XML_DECL)}<{root} id="{rng.randrange(10 ** 6)}" created="2026-{rng.randrange(1, 13):02d}-01">'
           f"<customer>{rng.choice(USERS)}</customer>{items}<!-- {rng.choice(NAME_WORDS)} --></{root}>")
    return f"/api/{root}s", doc, rng.choice(("application/xml", "text/xml", "application/xml; charset=UTF-8")), []


def xml(i):
    rng = _rng("xml", i)
    path, doc, ctype, extra = rng.choice((_soap, _xmlrpc, _atom, _data))(rng)
    text = doc.encode()
    headers = [("Host", "api.example.org"), ("User-Agent", rng.choice(API_CLIENTS)), ("Content-Type", ctype),
               ("Content-Length", str(len(text)))] + extra
    if rng.random() < 0.5:
        headers.append(("Authorization", f"Bearer {_jwt(rng)}"))
    return "POST", path, headers, text, "complete"


# ------------------------------------------------------------------ tokens

COOKIE_NAMES = ("session", "sid", "SESSIONID", "auth_token", "remember_me", "__Host-session", "csrftoken", "_xsrf",
                "connect.sid", "access_token", "refresh", "state", "_gid", "prefs")
CSRF_HEADERS = ("X-CSRF-Token", "X-XSRF-TOKEN", "X-Request-Token", "X-Auth-Token", "X-Api-Key")
QUERY_NAMES = ("token", "state", "code", "access_token", "signature", "sig", "nonce", "key", "id_token", "ticket")


def tokens(i):
    rng = _rng("tokens", i)
    headers = [("Host", "app.example.org"), ("User-Agent", rng.choice(API_CLIENTS + DAV_CLIENTS[:1]))]
    cookies = [f"{n}={token(rng)}" for n in rng.sample(COOKIE_NAMES, rng.randrange(0, 4))]
    if cookies:
        headers.append(("Cookie", "; ".join(cookies)))
    if rng.random() < 0.4:
        headers.append(("Authorization", f"Bearer {rng.choice((_jwt(rng), token(rng)))}"))
    if rng.random() < 0.5:
        headers.append((rng.choice(CSRF_HEADERS), token(rng)))
    base = rng.choice(("/api/v1/", "/app/", "/auth/", "/oauth/", "/s/", "/download/"))
    path = base + "/".join(rng.choice(NAME_WORDS) for _ in range(rng.randrange(1, 3)))
    if rng.random() < 0.3:
        path += "/" + rng.choice((token(rng), _uuid(rng), _hex(rng, 40)))
    query = []
    for name in rng.sample(QUERY_NAMES, rng.randrange(0, 3)):
        v = token(rng)
        query.append(f"{name}={urllib.parse.quote(v, safe='') if rng.random() < 0.6 else v}")
    target = path + ("?" + "&".join(query) if query else "")
    if rng.random() < 0.6:
        return "GET", target, headers, b"", "none"
    style = rng.randrange(3)
    if style == 0:
        form = {"csrf_token": token(rng), rng.choice(("name", "title", "q")): rng.choice(NAME_WORDS)}
        body = urllib.parse.urlencode(form).encode()
        ctype = "application/x-www-form-urlencoded"
    elif style == 1:
        body = " ".join(rng.choice(NAME_WORDS) for _ in range(rng.randrange(3, 30))).encode()
        ctype = rng.choice(("text/plain", "text/plain;charset=UTF-8", "text/plain; charset=utf-8"))
    else:
        body = json.dumps({"token": token(rng), "device": _uuid(rng), "ts": rng.randrange(10 ** 9)}).encode()
        ctype = rng.choice(("application/json", "application/octet-stream", "text/plain;charset=UTF-8"))
    headers += [("Content-Type", ctype), ("Content-Length", str(len(body)))]
    return "POST", target, headers, body, "complete"


# ------------------------------------------------------------------ identifiers

AREAS = ("Africa", "America", "Antarctica", "Arctic", "Asia", "Atlantic", "Australia", "Europe", "Indian", "Pacific")
PLACE_PREFIXES = ("Port", "San", "Santa", "New", "Saint", "El", "La", "Fort", "Lake", "Cape", "North", "South",
                  "Upper", "Grand")
SYLLABLES = ("ka", "lo", "mar", "ten", "vi", "sa", "ber", "do", "ri", "an", "tor", "el", "mon", "pa", "gu", "ra",
             "nes", "ul", "ko", "bri", "sel", "dar", "ost", "fen", "li", "qua", "zor", "hal", "wen", "tix", "cy",
             "jo", "xa", "ve", "mu", "ny")
MEDIA_TYPES = ("application/json", "application/pdf", "application/zip", "application/vnd.ms-excel",
               "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
               "application/vnd.oasis.opendocument.text", "application/octet-stream", "image/png", "image/jpeg",
               "image/svg+xml", "image/webp", "text/plain", "text/csv", "text/markdown", "text/x-python",
               "audio/mpeg", "video/mp4", "font/woff2", "multipart/form-data")
TOP_FOLDERS = ("Documents", "Music", "Shared", "Templates", "Downloads", "Archive", "Work", "Private", "Public")
OWNERS = tuple(u for u in USERS if "." not in u)
IDENTIFIER_NAMES = ("timezone", "tz", "zone", "type", "mimetype", "format", "repo", "repository", "path", "folder",
                    "file", "key", "setting", "view", "sort", "category", "source", "target", "dir", "location")


def _place_word(rng):
    return "".join(rng.choice(SYLLABLES) for _ in range(rng.randrange(2, 5))).capitalize()


def _place(rng):
    words = [_place_word(rng) for _ in range(rng.choice((1, 1, 1, 2, 2, 3)))]
    if rng.random() < 0.3:
        words.insert(0, rng.choice(PLACE_PREFIXES))
    return rng.choice(("_", "_", "_", "-")).join(words)


def _zone(rng):
    parts = [rng.choice(AREAS)] + ([_place_word(rng)] if rng.random() < 0.15 else []) + [_place(rng)]
    return "/".join(parts)


def _title(rng):
    return rng.choice(NAME_WORDS).capitalize()


def _invented(rng):
    """An invented word that is not a held-out name."""
    while True:
        w = _place_word(rng)
        if not held_out(w):
            return w


def etc_zone(rng):
    """A zone name in the tz database's `Etc` area with an invented name (never a real one, which is a canary)."""
    return f"Etc/{_invented(rng)}"


def identifier(rng):
    """One slash-separated identifier as an application puts it into a value (never a path or traversal)."""
    kind = rng.randrange(6)
    if kind <= 1:
        return _zone(rng)
    if kind == 2:
        return rng.choice(MEDIA_TYPES)
    if kind == 3:
        project = rng.choice(("_", "-", "")).join(_title(rng) for _ in range(rng.randrange(1, 4)))
        # Forge logins have no dots: `j.smith/team` would look like a host and path (SSRF, redirects).
        return f"{rng.choice(OWNERS)}/{project if rng.random() < 0.5 else project.lower()}"
    if kind == 4:
        parts = [rng.choice(TOP_FOLDERS)] + [_title(rng) for _ in range(rng.randrange(0, 3))]
        name = rng.choice(("_", "-", " ")).join(_title(rng) for _ in range(rng.randrange(1, 4)))
        return "/".join(parts) + f"/{name}{rng.choice(('', '_' + str(rng.randrange(2010, 2027))))}" \
            f".{rng.choice(EXTENSIONS)}"
    return "/".join(rng.choice(("_", "")).join(_title(rng) for _ in range(rng.randrange(1, 3)))
                    for _ in range(rng.randrange(2, 4)))


def identifiers(i):
    rng = _rng("identifiers", i)
    headers = [("Host", "app.example.org"), ("User-Agent", rng.choice(API_CLIENTS))]
    values = [(rng.choice(IDENTIFIER_NAMES), etc_zone(rng) if rng.random() < 0.1 else identifier(rng))
              for _ in range(rng.randrange(1, 4))]
    if rng.random() < 0.2:
        headers.append(("Cookie", f"{rng.choice(('tz', 'timezone', 'last_view', 'prefs_folder'))}="
                                  f"{urllib.parse.quote(identifier(rng), safe='/')}"))
    if rng.random() < 0.1:
        headers.append((rng.choice(("X-Timezone", "X-Time-Zone", "X-Client-Zone")), _zone(rng)))
    path = rng.choice(("/settings", "/api/v1/preferences", "/profile", "/search", "/files", "/app/view"))
    return _send(rng, path, values, headers)


def _send(rng, path, values, headers):
    """A request carrying the (name, value) pairs as a query string, a form body or a JSON body."""
    style = rng.randrange(3)
    if style == 0:
        safe = rng.choice(("", "/"))
        query = "&".join(f"{k}={urllib.parse.quote(v, safe=safe)}" for k, v in values)
        return "GET", f"{path}?{query}", headers, b"", "none"
    if style == 1:
        body = urllib.parse.urlencode(values + [("csrf_token", token(rng))]).encode()
        ctype = "application/x-www-form-urlencoded"
    else:
        body = json.dumps(dict(values)).encode()
        ctype = rng.choice(("application/json", "application/json; charset=utf-8"))
    headers = headers + [("Content-Type", ctype), ("Content-Length", str(len(body)))]
    return rng.choice(("POST", "PUT", "PATCH")), path, headers, body, "complete"


# ---------------------------------------------------------------------- folders

FOLDER_NAMES = tuple(n for n in TOP_FOLDERS + (
    "Videos", "Pictures", "Invoices", "Backups", "Scans", "Clients", "Exports", "Media", "Inbox", "Drafts", "Reports",
    "Screenshots", "Desktop", "Books", "Contracts", "Taxes", "Travel", "Family", "Recordings", "Assets", "Designs",
    "Slides", "Courses", "Letters", "Images", "Movies", "Podcasts", "Wallpapers", "Camera", "Imports", "Misc",
    "Personal", "Team", "Finance", "Marketing", "Sales", "Support", "Legal", "Meetings", "Archive 2024")
    if not held_out(n))
FOLDER_PARAMS = ("dir", "path", "folder", "parent", "target", "destination", "location", "file_target", "cwd",
                 "album", "collection")


def folder(rng):
    """One leading-slash folder value: `/Name`, `/Name/Sub` or `/Name/Sub/`, from real and invented names."""
    def segment():
        kind = rng.randrange(4)
        if kind <= 1:
            return rng.choice(FOLDER_NAMES)
        if kind == 2:
            return _invented(rng)
        return rng.choice(("_", "-", " ", "")).join(_title(rng) for _ in range(rng.randrange(1, 3)))
    parts = [segment() for _ in range(rng.choice((1, 1, 1, 2, 2, 3)))]
    rng.random()  # version 3's lower-case draw, kept so the other draws stay as they were (#142)
    return "/" + "/".join(parts) + ("/" if rng.random() < 0.2 else "")


def folders(i):
    rng = _rng("folders", i)
    headers = [("Host", "app.example.org"), ("User-Agent", rng.choice(API_CLIENTS))]
    values = [(rng.choice(FOLDER_PARAMS), folder(rng))]
    if rng.random() < 0.3:
        values.append((rng.choice(("name", "file", "title")), _file(rng)))
    path = rng.choice(("/files", "/api/v1/files", "/api/v1/move", "/share", "/app/files", "/gallery/album",
                       "/drive/list", "/sync"))
    return _send(rng, path, values, headers)


# --------------------------------------------------------------------- referers

# RFC 6761 reserved names. Not `.example`: 0.4.0 misses commix payloads because `example` bytes pull its
# score down (#133), and more benign values holding them would add weight in that direction.
RESERVED_TLDS = ("test", "invalid")
SUBDOMAINS = ("", "", "www.", "shop.", "blog.", "app.", "portal.", "intranet.", "news.", "forum.")
SCRIPT_PAGES = ("/", "/index.php", "/index.html", "/index.htm", "/index.asp", "/index.aspx", "/index.jsp",
                "/index.cfm", "/default.asp", "/default.aspx", "/default.htm", "/home.php", "/home.aspx", "/login.php",
                "/login.aspx", "/main.php", "/search.php", "/view.php", "/page.php", "/products.php", "/cart.php",
                "/account.php", "/profile.php", "/show.asp", "/list.jsp")


def _host(rng):
    words = [_invented(rng).lower() for _ in range(rng.choice((1, 1, 2)))]
    return f"{rng.choice(SUBDOMAINS)}{'-'.join(words)}.{rng.choice(RESERVED_TLDS)}"


def page_url(rng, host=None):
    """A URL of an ordinary page on an invented host, ending in a common script or index page."""
    dirs = [rng.choice((rng.choice(NAME_WORDS), _invented(rng).lower())) for _ in range(rng.choice((0, 0, 1, 1, 2)))]
    url = f"{rng.choice(('https', 'https', 'http'))}://{host or _host(rng)}" + "".join("/" + d for d in dirs) + \
        rng.choice(SCRIPT_PAGES)
    if rng.random() < 0.35:
        q = rng.choice((("page", rng.choice(NAME_WORDS)), ("id", str(rng.randrange(1, 100000))),
                        ("p", str(rng.randrange(1, 500))), ("lang", rng.choice(("en", "de", "cs", "fr"))),
                        ("q", rng.choice(NAME_WORDS)), ("cat", str(rng.randrange(1, 60)))))
        url += f"?{q[0]}={q[1]}"
    return url


def referers(i):
    rng = _rng("referers", i)
    host = _host(rng)
    headers = [("Host", "app.example.org"), ("User-Agent", rng.choice(API_CLIENTS[:2] + DAV_CLIENTS[:1])),
               ("Referer", page_url(rng, host if rng.random() < 0.5 else None))]
    if rng.random() < 0.5:
        headers.append(("Origin", f"{rng.choice(('https', 'http'))}://{host}"))
    path = rng.choice(("/api/v1/stats", "/comments", "/track", "/cart/add", "/newsletter", "/feedback", "/search",
                       "/login"))
    if rng.random() < 0.6:
        return "GET", f"{path}?{rng.choice(('page', 'ref', 'id'))}={rng.randrange(1, 1000)}", headers, b"", "none"
    # No URL in a value from version 4 (#139): the headers above are the family.
    return _send(rng, path, [(rng.choice(("name", "title", "comment")), rng.choice(NAME_WORDS))], headers)


# --------------------------------------------------------------------- uploads

UPLOAD_PART_NAMES = ("file", "files[]", "attachment", "document", "image", "media", "data", "avatar", "content")
# Never in a generated file, though chance could spell them: a held-out stem, and what an attack on files carries.
FILE_MARKERS = (b"../", b"file:", b"<!doctype", b"<!entity")


def binary_file(rng):
    """(format, bytes) of one generated file."""
    kind = rng.choice(("png", "png", "jpeg", "jpeg", "pdf", "pdf", "blob") + binfiles.FORMATS)
    while True:
        data = binfiles.MAKE[kind](rng, NAME_WORDS)
        low = data.lower()
        if not held_out(data.decode("utf-8", "replace")) and not any(m in low for m in FILE_MARKERS):
            return kind, data


def uploads(i):
    rng = _rng("uploads", i)
    kind, data = binary_file(rng)
    return send_file(rng, kind, data, i % 4 == 3)


def send_file(rng, kind, data, part, extra=None):
    """The request that sends a file: raw body, or a file part, with the bytes of extra in a text part beside it."""
    name = f"{rng.choice(NAME_WORDS)}{rng.choice(('', '-', '_', ' '))}{rng.randrange(1, 10 ** rng.randrange(1, 7))}" \
           f".{binfiles.EXTENSIONS.get(kind, kind)}"
    headers = [("Host", "storage.example.org"), ("User-Agent", rng.choice(API_CLIENTS))]
    # Hexadecimal and JWT only: base64 tokens are a family of their own, so its effect can be measured apart.
    auth = rng.randrange(4)
    if auth == 0:
        headers.append(("Authorization", f"Bearer {_jwt(rng)}"))
    elif auth == 1:
        headers.append(("Cookie", f"session={_hex(rng, 32)}"))
    if part:
        boundary = rng.choice(("----WebKitFormBoundary" + _hex(rng, 16), _hex(rng, 32), "-" * 26 + _hex(rng, 24)))
        head = f'--{boundary}\r\nContent-Disposition: form-data; name="'
        text = "".join(f'{head}{k}"\r\n\r\n{v}\r\n' for k, v in rng.sample(
            (("title", rng.choice(NAME_WORDS)), ("csrf_token", _hex(rng, 32)), ("album", str(rng.randrange(1, 999))),
             ("description", " ".join(rng.choice(NAME_WORDS) for _ in range(rng.randrange(2, 12))))),
            rng.randrange(0, 4))).encode()
        if extra is not None:
            text += f'{head}{rng.choice(TEXT_PART_NAMES)}"\r\n\r\n'.encode() + extra + b"\r\n"
        body = text + (f'{head}{rng.choice(UPLOAD_PART_NAMES)}"; filename="{name}"\r\n'
                f"Content-Type: {binfiles.MEDIA_TYPES[kind]}\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
        path = rng.choice(("/files", "/api/v1/attachments", "/media", "/profile/avatar", "/import"))
        headers += [("Content-Type", f"multipart/form-data; boundary={boundary}"), ("Content-Length", str(len(body)))]
        return "POST", path, headers, body, "complete"
    quoted = urllib.parse.quote(name)
    method, path = rng.choice((
        ("PUT", f"/bucket/{rng.choice(NAME_WORDS)}/{quoted}"), ("PUT", f"/objects/{_uuid(rng)}"),
        ("PUT", f"/storage/{rng.choice(NAME_WORDS)}/{rng.choice(NAME_WORDS)}/{quoted}"),
        ("PUT", f"/api/v1/blobs/{_hex(rng, 40)}"), ("POST", f"/api/v1/media?name={quoted}"),
        ("POST", f"/attachments/{rng.randrange(1, 10 ** 5)}/content"), ("PATCH", f"/transfers/{_uuid(rng)}")))
    label = rng.random()
    if label < 0.75:
        headers.append(("Content-Type", binfiles.MEDIA_TYPES[kind]))
    elif label < 0.95:
        headers.append(("Content-Type", "application/octet-stream"))
    headers.append(("Content-Length", str(len(data))))
    return method, path, headers, data, "complete"


# ----------------------------------------------------------------- upload_text

TEXT_PART_NAMES = ("caption", "comment", "summary", "keywords")
INSPECTED = 1600  # a decoded body up to this size is scored whole; of a longer one only its two ends (C6)
MAX_BODY = 131_072  # the default largest body prefix the pipeline inspects


def harmless_text(rng, size, markup=True):
    """Exactly size bytes of what programs and people write into a file's text areas. No URL without markup."""
    w = lambda: rng.choice(NAME_WORDS)  # noqa: E731
    makers = [
        lambda: f"{w().capitalize()} {w()} of the {w()}, {w()} and {w()}. ",
        lambda: f"{rng.choice(USERS).capitalize()}'s {w()} - \"{w()} {w()}\" (v{rng.randrange(1, 9)}); ",
        lambda: f"Please select the {w()} from the list, update the {w()} or drop it where {w()} = {rng.randrange(99)}. ",
        lambda: f"Exposure 1/{rng.choice((60, 125, 250))} sec; f/{rng.randrange(2, 16)}.{rng.randrange(10)}; "
                f"ISO {rng.choice((100, 200, 400, 800))}; {rng.randrange(18, 200)} mm\n",
        lambda: f"{w()}={rng.randrange(10 ** 4)}; {w()}={w()}; quality={rng.randrange(60, 100)}%\n",
        lambda: json.dumps({w(): w(), "pages": rng.randrange(90), "tags": [w(), w()], "final": rng.random() < 0.5}) + "\n",
        lambda: f"Created with {w().capitalize()} Writer {rng.randrange(1, 9)}.{rng.randrange(10)} (x86_64); "
                f"build {_hex(rng, 8)}\n",
        lambda: f"{w()}/{rng.randrange(2010, 2027)}/{w()}.{rng.choice(EXTENSIONS)} | {w()} & {w()} | $"
                f"{rng.randrange(900)}.{rng.randrange(10, 99)}\n",
        lambda: f"2026-{rng.randrange(1, 13):02d}-{rng.randrange(1, 29):02d}T{rng.randrange(24):02d}:15:00Z,{w()},"
                f"{rng.randrange(10 ** 5)},{w()}\n"]
    if markup:
        makers += [
            lambda: f"<p>{w().capitalize()} <b>{w()}</b> {w()}</p>\n",
            lambda: '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
                    f'<rdf:Description dc:title="{w()} {w()}" xmlns:dc="http://purl.org/dc/elements/1.1/"/></rdf:RDF>'
                    "</x:xmpmeta>\n"]
    out = ""
    while len(out) < size:
        out += rng.choice(makers)()
    return out[:size].encode()


def _size(rng, low, high):
    """A generated file of low to high bytes: one that has such a size, or media data grown to it."""
    grown = high > INSPECTED and rng.random() < (0.8 if low > 8000 else 0.15)
    while True:
        kind, data = binary_file(rng)
        if grown:
            data = binfiles.grow(rng, kind, data, rng.randrange(low, high))
        if data is not None and low <= len(data) <= high:
            return kind, data


def file_with_text(rng, text, low=0, high=MAX_BODY - 4096, place=None):
    """(kind, body, offset of text in the decoded body, how) of a generated file that holds text, or None.

    The text is in a text area of the format or between any two bytes of the file. The text is the same bytes in
    the body, and its decoded form is found once in the decoded body; place asks where the scored windows
    (windows.payload_windows) have it: `head` or `tail` of a long body, `middle`, which no window reads, or None:
    anywhere a window holds it. Attacks and harmless text go through this one function, so where a text sits, and
    in what file, says nothing about what it is.
    """
    want = shrike_core.decode("body_raw", text)
    for _ in range(40):
        kind, data = _size(rng, low, high)
        how, end = "text area", rng.random() < 0.5 if place in (None, "middle") else place == "tail"
        body = binfiles.with_text(kind, data, text, end) if place != "middle" and rng.random() < 0.6 else None
        if body is None:
            how = "between bytes"
            if place == "middle" or (place is None and rng.random() < 0.2):
                at = rng.randrange(len(data) + 1)
            elif end:
                at = len(data) - rng.randrange(min(len(data), 600) + 1)
            else:
                at = rng.randrange(min(len(data), 800) + 1)
            body = data[:at] + text + data[at:]
        decoded = shrike_core.decode("body_raw", body)
        if len(body) > MAX_BODY or decoded.count(want) != 1:
            continue
        at = decoded.index(want)
        holding, touching = windows.payload_windows(len(decoded), at, len(want))
        if place == "middle":
            if holding or touching:
                continue
        elif not holding or place == "head" and holding[0] >= 4 or place == "tail" and holding[-1] < 4:
            continue
        return kind, body, at, how
    return None


# Lengths of the harmless texts: about the quantiles of the training payloads.
TEXT_SIZES = ((8, 22), (22, 37), (37, 66), (66, 114), (114, 300))


def upload_text(i):
    rng = _rng("upload_text", i)
    size = rng.randrange(*rng.choice(TEXT_SIZES)) if rng.random() < 0.95 else rng.randrange(300, 1050)
    part = i % 5 == 4
    while True:
        text = harmless_text(rng, size, markup=not part)
        if part:
            kind, body = binary_file(rng)
        else:
            made = file_with_text(rng, text)
            if made is None:
                continue
            kind, body = made[:2]
        low = body.lower()
        if not held_out(body.decode("utf-8", "replace")) and not any(m in low for m in FILE_MARKERS):
            return send_file(rng, kind, body, part, text if part else None)


# --------------------------------------------------------------- base64_tokens

TOKEN_COOKIES = ("session", "sid", "auth", "token", "remember", "ticket", "csrf", "device", "login", "app_session")
TOKEN_FIELDS = ("token", "csrf_token", "signature", "nonce", "state", "digest", "key", "cursor", "hash", "ticket")
TOKEN_HEADERS = ("X-CSRF-Token", "X-Signature", "X-Session-Token", "X-Device-Token", "X-Content-Digest")


def base64_token(rng):
    """Random standard base64 that holds a `/` or a `+`, with its padding."""
    n = rng.choice((12, 15, 16, 18, 20, 24, 24, 30, 32, 32, 36, 40, 48, 64, 96))
    while True:
        value = _b64(rng, n)
        if ("/" in value or "+" in value) and "//" not in value:  # `//` starts a host-relative URL
            return value


def base64_tokens(i):
    rng = _rng("base64_tokens", i)
    headers = [("Host", "app.example.org"), ("User-Agent", rng.choice(API_CLIENTS))]
    place = rng.randrange(4)
    if place <= 1 or rng.random() < 0.3:
        cookies = []
        for name in rng.sample(TOKEN_COOKIES, rng.choice((1, 1, 2, 3))):
            v, style = base64_token(rng), rng.randrange(10)
            cookies.append(f"{name}=" + (f'"{v}"' if style == 0 else urllib.parse.quote(v, safe="") if style <= 3 else v))
        headers.append(("Cookie", "; ".join(cookies)))
    if rng.random() < 0.3:
        headers.append((rng.choice(TOKEN_HEADERS), base64_token(rng)))
    path = rng.choice(("/", "/account", "/api/v1/session", "/dashboard", "/api/v1/messages", "/settings", "/orders"))
    if place <= 1:
        return "GET", path, headers, b"", "none"
    values = [(name, base64_token(rng)) for name in rng.sample(TOKEN_FIELDS, rng.choice((1, 1, 2)))]
    if rng.random() < 0.5:
        values.append((rng.choice(("name", "title", "q")), rng.choice(NAME_WORDS)))
    return _send(rng, path, values, headers)


# ------------------------------------------------------------------ opaque paths (version 9, #270)

OPAQUE_PREFIXES = ("/api/v1/objects", "/api/v2/files", "/api/v1/items", "/s", "/f", "/d", "/files", "/media", "/blobs",
                   "/v1/buckets", "/content", "/shares", "/attachments", "/download", "/storage/v1/b", "/assets",
                   "/drive/items", "/p", "/u", "/raw")
OPAQUE_WORDS = ("versions", "revisions", "children", "content", "thumbnail", "preview", "meta", "parts", "objects",
                "items", "blocks", "chunks", "latest", "original", "small", "large")
ACCENTED = ("café", "résumé", "größe", "año", "smörgås", "jalapeño", "crème", "façade", "über", "naïve", "déjà",
            "ångström", "zürich", "señal", "příloha", "łódka", "ökonomie", "brûlée")
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
# What path_guard refuses in a segment (percent-decoded, any case): script extensions anywhere in the segment, and
# the names traversal attacks target (probes.TRAVERSAL_TARGETS' and other common ones).
SCRIPT_EXTENSIONS = (".php", ".phtml", ".phar", ".asp", ".aspx", ".ashx", ".jsp", ".jspx", ".cgi", ".pl", ".py", ".rb",
                     ".sh", ".exe", ".dll", ".bat", ".cmd", ".ps1", ".war", ".cfm")
TARGET_FILES = ("passwd", "shadow", "hosts", "group", "nginx.conf", "environ", "cmdline", "id_rsa", ".bash_history",
                "access.log", "win.ini", "boot.ini", "system.ini", "web.config", ".htaccess", ".htpasswd", ".env",
                "web-inf", "meta-inf", "etc", "proc", "root", "windows", "system32")
ENCODED_BAD = ("%2e", "%2f", "%5c", "%00", "%25", "%u", "%c0", "%c1", "%e0%80", "%f0%80")


def path_guard(path):
    """None when a generated path is safe to teach as benign, else what is wrong with it."""
    raw = path.split("?", 1)[0]
    low = raw.lower()
    for bad in ENCODED_BAD + ("\\", "//"):
        if bad in low:
            return f"holds {bad}"
    try:
        decoded = urllib.parse.unquote(raw, errors="strict")
    except UnicodeDecodeError:
        return "invalid UTF-8"
    for seg in decoded.split("/")[1:]:
        s = seg.lower()
        if s in ("", ".", "..") or "\x00" in s:
            return f"segment {seg!r}"
        if any(e in s for e in SCRIPT_EXTENSIONS):
            return f"script extension in {seg!r}"
        if s in TARGET_FILES or any(s.endswith(t) for t in TARGET_FILES if t.startswith(".")):
            return f"target name {seg!r}"
    return None


def _ulid(rng):
    return "".join(rng.choice(CROCKFORD) for _ in range(26))


def _opaque_segment(rng):
    kind = rng.randrange(6)
    if kind == 0:
        return _uuid(rng)
    if kind == 1:
        return _hex(rng, rng.choice((32, 40, 64)))
    if kind == 2:
        return _b64(rng, rng.choice((16, 18, 24, 32, 48)), urlsafe=True, pad=False)
    if kind == 3:
        return _ulid(rng)
    if kind == 4:
        return str(rng.randrange(1, 10 ** rng.randrange(3, 12)))
    return rng.choice(OPAQUE_WORDS)


def encoded_file_name(rng):
    """A file name with spaces and accented letters, percent-encoded as UTF-8."""
    words = [rng.choice(ACCENTED if rng.random() < 0.4 else NAME_WORDS) for _ in range(rng.choice((1, 2, 2, 3)))]
    name = rng.choice((" ", "_", "-", " - ")).join(words)
    name += rng.choice(("", f" {rng.randrange(2010, 2027)}", " (1)", " (copy)", f" v{rng.randrange(2, 9)}"))
    return urllib.parse.quote(f"{name}.{rng.choice(EXTENSIONS)}", safe="")


def opaque_path(rng):
    """A path of 2 to 9 segments under a service prefix, with at least one opaque id."""
    while True:
        segs = [_opaque_segment(rng) for _ in range(rng.randrange(1, 7))]
        if all(s in OPAQUE_WORDS or s.isdigit() for s in segs):
            segs.append(_uuid(rng))
        if rng.random() < 0.55:
            segs.append(encoded_file_name(rng))
        path = rng.choice(OPAQUE_PREFIXES) + "".join("/" + s for s in segs)
        if path_guard(path) is None and not held_out(urllib.parse.unquote(path)):
            return path


def opaque_paths(i):
    rng = _rng("opaque_paths", i)
    headers = [("Host", "storage.example.org"), ("User-Agent", rng.choice(API_CLIENTS + DAV_CLIENTS[:3]))]
    if rng.random() < 0.5:
        headers.append(("Authorization", f"Bearer {_jwt(rng)}"))
    path = opaque_path(rng)
    if rng.random() < 0.3:
        path += "?" + rng.choice((f"v={_hex(rng, 8)}", "download=1", f"size={rng.choice((64, 256, 1024))}",
                                  f"rev={rng.randrange(1, 200)}"))
    method = rng.choice(("GET", "GET", "GET", "HEAD", "DELETE", "PUT"))
    if method == "PUT":
        _kind, data = binary_file(rng)
        headers.append(("Content-Type", "application/octet-stream"))
        return method, path, headers, data, "complete"
    return method, path, headers, b"", "none"


# ------------------------------------------------------------------ page referers (version 9, #270)

# Public top-level domains: not `.com`, `.org` or `.net`, which the Referer probes use (probes.py).
PUBLIC_TLDS = ("de", "fr", "nl", "it", "es", "se", "ch", "at", "pl", "cz", "be", "dk", "fi", "pt", "io", "co.uk",
               "com.au", "ca", "eu", "info")
# The page names of the Referer probes (probes.REFERER_PAGES): never generated, so the probes stay unseen.
PROBE_PAGE_FILES = ("index.php", "default.aspx", "index.html", "login.php", "products.php", "home.aspx", "search.php")
PAGE_REFERER_PAGES = tuple(p for p in SCRIPT_PAGES if p.lstrip("/") not in PROBE_PAGE_FILES)


def _public_host(rng):
    words = [_invented(rng).lower() for _ in range(rng.choice((1, 1, 2)))]
    return f"{rng.choice(SUBDOMAINS)}{'-'.join(words)}.{rng.choice(PUBLIC_TLDS)}"


def public_page_url(rng, host=None):
    """A URL of an ordinary page on an invented host under a public top-level domain (not a probe's)."""
    dirs = [rng.choice((rng.choice(NAME_WORDS), _invented(rng).lower())) for _ in range(rng.choice((0, 0, 1, 1, 2)))]
    url = f"{rng.choice(('https', 'https', 'http'))}://{host or _public_host(rng)}" + "".join("/" + d for d in dirs) + \
        rng.choice(PAGE_REFERER_PAGES)
    if rng.random() < 0.35:
        q = rng.choice((("page", rng.choice(NAME_WORDS)), ("id", str(rng.randrange(1, 100000))),
                        ("p", str(rng.randrange(1, 500))), ("lang", rng.choice(("en", "de", "cs", "fr"))),
                        ("cat", str(rng.randrange(1, 60)))))
        url += f"?{q[0]}={q[1]}"
    return url


def page_referers(i):
    rng = _rng("page_referers", i)
    host = _public_host(rng)
    headers = [("Host", "app.example.org"), ("User-Agent", rng.choice(API_CLIENTS[:2] + DAV_CLIENTS[:1])),
               ("Referer", public_page_url(rng, host if rng.random() < 0.5 else None))]
    if rng.random() < 0.4:
        headers.append(("Origin", f"{rng.choice(('https', 'http'))}://{host}"))
    path = rng.choice(("/api/v1/stats", "/comments", "/track", "/cart/add", "/newsletter", "/feedback", "/search",
                       "/login", "/assets/app.js", "/events"))
    # A visit or item number, so that no target and body repeat between train and validation: the Referer is
    # what this family teaches, and calibration has to meet it on requests it has not seen.
    if rng.random() < 0.6:
        return "GET", f"{path}?{rng.choice(('page', 'ref', 'id'))}={rng.randrange(1, 10 ** 9)}", headers, b"", "none"
    return _send(rng, path, [(rng.choice(("name", "title", "comment")), rng.choice(NAME_WORDS)),
                             ("id", str(rng.randrange(1, 10 ** 9)))], headers)


# ------------------------------------------------------------------ session tokens (version 10, #281)

SESSION_COOKIES = ("session_token", "sess", "auth_token", "app_token", "user_token", "sid", "token", "remember_token",
                   "login_token", "device_token", "session_id", "access")
SESSION_HEADERS = ("X-Session-Token", "X-Auth-Token", "X-Device-Token", "X-User-Token")
OTHER_COOKIES = (("lang", ("en", "de", "fr", "cs", "sk", "es", "pt_BR")), ("theme", ("light", "dark", "auto")),
                 ("tz", ("UTC", "Europe-Berlin", "America-New_York")), ("consent", ("1", "0", "all", "necessary")))
PAGE_PATHS = ("/", "/login", "/logout", "/index", "/dashboard", "/workspace/{w}", "/settings/{w}", "/account/{w}",
              "/api/v2/{w}", "/app/{w}/list", "/profile", "/notifications")
# Path and command words a `/`-separated part of a token must not be (`/usr/bin/python3` is a cmdi cookie payload).
UNIX_WORDS = ("bin", "usr", "etc", "tmp", "var", "dev", "proc", "sys", "opt", "lib", "sbin", "boot", "home", "root", "sh",
              "bash", "zsh", "python", "python3", "perl", "php", "ruby", "nc", "ncat", "id", "ls", "cat", "env", "wget",
              "curl", "whoami", "uname", "echo", "chmod", "rm", "mv", "cp", "ping", "run", "self", "local", "share")


def token_guard(value):
    """None when a base64 value is safe to teach as benign (random bytes), else what is wrong with it."""
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    except ValueError:
        return "not standard base64"
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in raw)
    if printable >= 0.75 * len(raw):
        return "decodes to printable text"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None and all(c.isprintable() or c in "\t\r\n" for c in text):
        return "decodes to UTF-8 text"
    if "//" in value:
        return "holds //"
    if value.startswith("/"):
        return "starts with /"
    for part in value.split("/"):
        if part.lower() in TARGET_FILES or part.lower() in UNIX_WORDS:
            return f"part {part!r} is a path or command word"
        if re.fullmatch(r"[a-z]{3,}[0-9]*", part):
            return f"part {part!r} is word-shaped"
    return None


def session_token(rng):
    """Random bytes as standard base64 with at least two `/`, padded or not."""
    while True:
        n = rng.choice((16, 18, 24, 24, 24, 30, 32, 36, 48))
        raw = bytes(rng.getrandbits(8) for _ in range(n))
        value = base64.b64encode(raw).decode()
        if rng.random() >= 0.5:
            value = value.rstrip("=")
        if value.count("/") >= 2 and token_guard(value) is None and not held_out(value):
            return value


def session_tokens(i):
    rng = _rng("session_tokens", i)
    headers = [("Host", "app.example.org"), ("User-Agent", rng.choice(API_CLIENTS[:2] + DAV_CLIENTS[:1]))]
    cookies = [f"{n}={rng.choice(v)}" for n, v in rng.sample(OTHER_COOKIES, rng.randrange(0, 3))]
    for name in rng.sample(SESSION_COOKIES, rng.choice((1, 1, 1, 2))):
        v = session_token(rng)
        cookies.insert(rng.randrange(len(cookies) + 1), f"{name}=" + (urllib.parse.quote(v, safe="") if rng.random() < 0.15 else v))
    headers.append(("Cookie", "; ".join(cookies)))
    if rng.random() < 0.2:
        headers.append((rng.choice(SESSION_HEADERS), session_token(rng)))
    if rng.random() < 0.1:
        headers.append(("Authorization", f"Bearer {session_token(rng)}"))
    path = rng.choice(PAGE_PATHS).format(w=rng.choice(NAME_WORDS))
    if rng.random() < 0.25:
        path += "?" + rng.choice((f"page={rng.randrange(1, 40)}", "format=json", f"v={_hex(rng, 8)}", "lang=en"))
    if rng.random() < 0.8:
        return "GET", path, headers, b"", "none"
    return _send(rng, path, [(rng.choice(("name", "title", "q")), rng.choice(NAME_WORDS))], headers)


# ------------------------------------------------------------------ file names (version 10, #281)

# Not under `/dav/`: that is the held-out application's path, which the families written after its test set
# was read never carry (test_guided_families_copy_nothing_from_the_benign_test_set).
FILE_ROOTS = ("/webdav", "/files", "/drive/files", "/cloud/files", "/share/files", "/storage/files")
FILE_EXTENSIONS = EXTENSIONS + ("json", "jpeg", "mp4", "pptx", "heic", "epub")
NAME_SUFFIXES = ("", "", "_final", " final", " (copy)", " (copy) (2)", " (1)", " (2)", " (3)", " - Copy", "_v2",
                 " v3", "_old", " draft")


def human_file_name(rng):
    """A file name as people make them: words, separators, a copy or version suffix, an extension."""
    words = [rng.choice(ACCENTED if rng.random() < 0.25 else NAME_WORDS) for _ in range(rng.choice((1, 2, 2, 3, 3, 4)))]
    name = rng.choice((" ", "-", "_", " - ", "-", " ")).join(words)
    if rng.random() < 0.2:
        name += rng.choice((f" {rng.randrange(2015, 2027)}-{rng.randrange(1, 13):02d}-{rng.randrange(1, 29):02d}",
                            f"_{rng.randrange(2015, 2027)}", f" {rng.randrange(1, 100)}"))
    name += rng.choice(NAME_SUFFIXES)
    return f"{name}.{rng.choice(FILE_EXTENSIONS)}"


def file_path(rng, user):
    """`<root>/<user>/<folders>/<name>` with the segments encoded as clients do."""
    while True:
        folders = [rng.choice(TOP_FOLDERS + tuple(w.capitalize() for w in NAME_WORDS)) for _ in range(rng.randrange(0, 4))]
        if rng.random() < 0.2 and folders:
            folders[-1] += rng.choice((" (copy)", " 2024", " old", " - shared"))
        safe = rng.choice(("", "()"))  # clients differ in whether they encode parentheses
        segs = [urllib.parse.quote(x, safe=safe) for x in [user] + folders + [human_file_name(rng)]]
        path = rng.choice(FILE_ROOTS) + "/" + "/".join(segs)
        if path_guard(path) is None and not held_out(urllib.parse.unquote(path)):
            return path


def file_names(i):
    rng = _rng("file_names", i)
    user = rng.choice(USERS) + (str(rng.randrange(1, 1000)) if rng.random() < 0.3 else "")
    path = file_path(rng, user)
    headers = [("Host", "files.example.org"), ("User-Agent", rng.choice(DAV_CLIENTS + API_CLIENTS[:2]))]
    if rng.random() < 0.5:
        headers.append(("Authorization", "Basic " + base64.b64encode(f"{user}:{_b64(rng, 18)}".encode()).decode()))
    else:
        headers.append(("Cookie", f"{rng.choice(('session', 'sid', 'auth'))}={token(rng)}"))
    method = rng.choice(("GET", "GET", "GET", "HEAD", "PUT", "PUT", "DELETE", "MOVE", "COPY"))
    if method in ("MOVE", "COPY"):
        headers += [("Destination", f"https://files.example.org{file_path(rng, user)}"), ("Overwrite", rng.choice(("T", "F")))]
    if method == "PUT":
        _kind, data = binary_file(rng)
        headers += [("Content-Type", "application/octet-stream"), ("Content-Length", str(len(data)))]
        return method, path, headers, data, "complete"
    return method, path, headers, b"", "none"


FAMILIES = {"webdav": webdav, "xml": xml, "tokens": tokens, "identifiers": identifiers, "folders": folders,
            "referers": referers, "uploads": uploads,
            "base64_tokens": base64_tokens, "upload_text": upload_text,
            "opaque_paths": opaque_paths, "page_referers": page_referers,
            "session_tokens": session_tokens, "file_names": file_names}


class HardNegatives:
    """The `hard-negatives` source, generated (no raw data)."""

    def read(self, source, raw, manifest, report):
        if source["kind"] != "benign":
            raise ValueError(f"{source['name']}: hard negatives are benign, not {source['kind']}")
        report["generator"] = {"version": GENERATOR_VERSION, "seed": SEED, "families": dict(COUNTS),
                               "zlib": zlib.ZLIB_RUNTIME_VERSION}
        for family, n in COUNTS.items():
            make = FAMILIES[family]
            for i in range(n):
                method, target, headers, body, state = make(i)
                yield records.request_record(
                    id=f"{source['name']}/{family}/{i}", source=source["name"], licence=source["licence"],
                    label="benign", group=f"{family}/{i // GROUP_SIZE}", method=method.encode(),
                    target=target.encode(), headers=[(k.encode(), v.encode()) for k, v in headers],
                    body=body, body_state=state)
