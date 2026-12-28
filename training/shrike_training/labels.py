"""Which recorded attack requests are scored as attacks, and as which class (issues #153, #157 and the recon class).

A recorded request (attack lab) is labelled by the window of the tool run that sent it, not by what it holds. Two
evaluation bases are reported side by side (`evaluate`):

- **current** (issue #153): the recorded label; an `xss` request that carries nothing an XSS payload needs is set
  aside (`xss_set_aside`).
- **per template** (issue #157), on the same test requests, byte for byte:
  - a nuclei tag-run request (tool `nuclei-tags`) is labelled by the templates that could have sent it, not by the
    run (`nuclei_label`);
  - a recorded request of any class that carries no payload is set aside, `payload_free` or `uninspected`, as
    `xss_set_aside` does for xss (`set_aside`);
  - a payload-free request of a scanner (RECON_TOOLS: nikto's and ZAP's probes for files and pages, with no payload
    in them) is class `recon`: detection on it is reported, it is never in a gate (`evaluation_label`);
  - a request of an injection tool (PAYLOAD_TOOLS) is never set aside;
  - a request whose only payload is a server-side script's file name in an upload or a file parameter is class
    `upload` (decision 0018, `script_upload`): reported like `recon`, never in a gate, since the engine does not read
    the file's contents. `evaluate` applies it; `evaluation_label` does not, so the training and body-probe paths
    that use it are unchanged.

`recon` is the one rule that reaches training: split leaves a recon request out of train and validation, as it
leaves out an attack request with no flagged field (issue #110), so a scanner's request for a random file name is
never trained on as an attack.

Every rule errs wide: a false match keeps a request in the attack set as recorded, which is safe; a miss would hide a
real attack. The rules read field values only, never a score. They were written after the misses were seen; decision
0016 records them and the residual measured on samples of what they set aside.

Train and test differ: a payload-free request of a training tool (a crawl step of nuclei's DAST run or XSStrike)
is still trained on as an attack when the prefilter flags a field of it, while the same shape is set aside in test.
Training leaves out only unflagged attack requests (issue #110) and recon. This does not flatter the test numbers.
"""

import base64
import binascii
import functools
import pathlib
import re
import urllib.parse
import zlib

from . import records

# ------------------------------------------------------------------ xss (issue #153)

# What an XSS payload needs at least one of (issue #153). It errs wide: a false match keeps a crawl or probe request
# in the attack set, which is safe; a miss would hide a real attack.
XSS_META = re.compile(
    rb"[<>\"'`]|\xef\xbc[\x9c\x9e]"                      # brackets and quotes, fullwidth < >
    rb"|&#|&[a-z]{2,10};"                                   # numeric and named entities
    rb"|\\u00[23]|\\u\{|\\x[0-9a-f]{2}|\\[0-7]{2,3}|%u00[23]|\+AD[w4]-|%[0-9a-f]{2}"  # escapes, leftover encoding, UTF-7
    rb"|data:(?!image/(?:png|gif|jpe?g|webp))|\bon[a-z]{3,}\s*=|expression\s*\(|-moz-binding"
    rb"|\b(?:alert|prompt|confirm|eval|print)\s*\)?\s*(?:\?\.\s*)?[(`/]|document\s*\.|window\s*\.|constructor"
    rb"|\{\{|\$\{|#\{|\[/?script\]|[\r\n\x00]", re.I)
XSS_SCHEME = re.compile(rb"(?:java|vb|live)script:", re.I)  # checked after stripping tab, CR, LF and NUL
# In a parameter, path or body value (not a header, where browsers put such characters): a call, a statement or
# pipe separator, a traversal; and, outside the path, a URL or a protocol-relative or backslash host.
XSS_VALUE = re.compile(rb"[A-Za-z_$][\w$.]*\s*\)?\s*(?:\?\.\s*)?\(|\.\./|\.\.\\|[;|]")
XSS_URL = re.compile(rb"[a-z][a-z0-9+.-]*://|^\s*(?://|/\\|\\\\)", re.I)
XSS_BASE64 = re.compile(rb"^[A-Za-z0-9+/_ -]{12,}={0,2}$")
UNINSPECTED = re.compile(rb"\.svgz?(?:[?#]|$)", re.I)
SAML = {b"samlresponse", b"samlrequest"}  # parameters whose base64 value is an XML message, often deflated


def _text(d):
    return sum(32 <= c < 127 or c in b"\t\r\n" for c in d) >= 0.9 * len(d)


def _base64_text(v):
    """(text, opaque) of a value that looks like base64: the decoded text (raw-inflated first when that works), or
    None and whether it decoded to bytes that are not text."""
    if not XSS_BASE64.match(v):
        return None, False
    b64 = v.replace(b" ", b"+")
    try:
        d = base64.b64decode(b64 + b"=" * (-len(b64) % 4), altchars=b"-_" if b"-" in b64 or b"_" in b64 else None)
    except (binascii.Error, ValueError):
        return None, False
    if _text(d):
        return d, False
    try:
        d = zlib.decompressobj(-15).decompress(d, 1 << 20)
    except zlib.error:
        return None, True
    return (d, False) if d and _text(d) else (None, True)


def xss_payload(field):
    """True when the field's value carries something an XSS payload needs (issue #153)."""
    v = records.get_bytes(field, "decoded")
    if XSS_META.search(v) or XSS_SCHEME.search(re.sub(rb"[\t\r\n\x00]", b"", v)):
        return True
    if field["kind"] == "header":
        return False
    if XSS_VALUE.search(v) or (field["kind"] != "path" and XSS_URL.search(v)):
        return True
    d, _opaque = _base64_text(v)
    # Bytes that are not text, even after a raw inflate, are an id or a token, whatever they hold.
    return bool(d and (XSS_META.search(d) or XSS_SCHEME.search(d) or XSS_VALUE.search(d) or XSS_URL.search(d)))


def _saml_opaque(rec):
    """True when a SAMLRequest or SAMLResponse value decodes to bytes that are not text: a message not inspected."""
    name = None
    for f in rec["fields"]:
        v = records.get_bytes(f, "decoded")
        if f["kind"].endswith("_name"):
            name = v.lower()
        elif name in SAML and _base64_text(v)[1]:
            return True
    return False


def _uninspected(rec):
    """True when the payload of a request may sit in a part the MVP does not inspect (an upload, an .svg, an opaque
    SAML message)."""
    return _saml_opaque(rec) or any(f["kind"] == "multipart_filename" or (f["kind"] != "header" and UNINSPECTED.search(
        records.get_bytes(f, "decoded"))) for f in rec["fields"])


def xss_set_aside(rec):
    """None, or why a recorded xss attack request is not scored as an attack: `payload_free` or `uninspected`."""
    if rec["label"] != "xss" or rec.get("payload_fields") is not None or any(xss_payload(f) for f in rec["fields"]):
        return None
    return "uninspected" if _uninspected(rec) else "payload_free"


XSS_SET_ASIDE = ("payload_free", "uninspected")

# --------------------------------------------------------- any class (issue #157)

# What a payload of another class can need that the XSS rule does not catch, in any value (a header's too): a file
# an attack reads, an SQL or shell keyword before a space, an SQL condition or comment terminator, a shell command or a
# PHP, Java or framework callable as the whole value, an expression or arithmetic probe, an account an exploit creates.
# Wide on purpose, like the XSS rule: a false match keeps a request in the attack set, which is safe.
PAYLOAD_VALUE = re.compile(
    # a file an attack reads or writes, a traversal
    rb"/etc/|/proc/|/var/|/opt/|/windows/|win\.ini|system\.ini|boot\.ini|web-inf|meta-inf|\bc:[\\/]|\.\.[\\/]"
    rb"|(?:^|[/\\])\.\.$|/bin/(?:sh|bash|passwd|busybox)\b|\\(?:users|windows|winnt|inetpub)\b"
    rb"|(?:^|/)etc/(?:passwd|shadow|hosts)\b|^passwd$|wp-config\.php|web\.config\b"
    # SQL: a keyword before a space, a condition, a numeric context closed, a comment terminator
    rb"|\b(?:and|or|xor|union|select|insert|update|delete|drop|sleep|waitfor|benchmark|pg_sleep|having|rlike)\b[\s+(]"
    rb"|\b(?:order|group)[\s+]+by\b|\bcase[\s+]+when\b|^-?\d+\)|\bfrom[\s+]+\w+[\s+]*--|[\s+]--[\s+]*-?$"
    # a shell command before a space, or as the whole value
    rb"|\b(?:cat|whoami|uname|wget|curl|nslookup|ping|bash|powershell|nc|ncat|ifconfig|ipconfig|id|echo|rev|nl|nohup)"
    rb"[\s+]"
    rb"|^(?:whoami|uname|ifconfig|ipconfig|hostname|printenv)$"
    # a PHP callable as a whole value, alone or in a nested query (`_path=a=1&_controller=phpinfo`)
    rb"|(?:^|[=&?])(?:phpinfo|phpcredits|system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|assert|eval"
    rb"|var_dump|print_r|printf|md5|array_filter|array_map|call_user_func(?:_array)?|create_function"
    rb"|file_put_contents|file_get_contents|base64_decode|unserialize)(?:$|&)"
    # a Java or framework gadget, an account an exploit creates
    rb"|java\.lang\.|ProcessBuilder|RuntimeUtil|invokefunction|__construct\b|\\think\\|Ignition\\Solutions"
    rb"|wp_insert_user|createadministrator|^(?:administrator|_admin)$"
    # an expression or arithmetic probe (`%{128*128}`, `$\A{3*3333}`, `[@225*40323%]`, `8601*6460`)
    rb"|[%$#]\\?[a-z]?\{|\*\{|<%|\[@?[a-z]?\d+\*\d+%?\]|\d+\s*\*\s*\d{2,}|\d{2,}\s*\*\s*\d+"
    # NoSQL and LDAP operators, a shellshock function
    rb"|\[\$[a-z]+\]|^\$[a-z]+$|\*\)|\)\(|\(\)\s*\{"
    # an HTTP.sys range overflow (MS15-034), a Jolokia-escaped URL (`http:!/!/host`)
    rb"|bytes=\d*-\d{15,}|[a-z]{3,5}:!/!/", re.I)
# A parameter name that is the attack: a dynamic-loader or interpreter variable (LD_DEBUG, LD_PRELOAD, PHPRC), an
# argument (`--configPath`).
PAYLOAD_NAME = re.compile(rb"^(?:LD_[A-Z_]+|PHPRC|BASH_ENV|PERL5OPT|PYTHONPATH|NODE_OPTIONS|GCONV_PATH)$|^--?[a-z]",
                          re.I)
# A command as the whole value of a parameter whose name says it runs one, or whose name is a number or a random
# token (a web shell's): `cmd=id`, `0=id`, Ray's `entrypoint=id`. `_fields=id` stays payload-free.
COMMAND_NAME = re.compile(rb"^(?:cmd|command|cmdline|exec|execute|shell|run|script|entrypoint|c|\d+|[a-z0-9]{20,})$",
                          re.I)
COMMAND_WORD = re.compile(rb"^(?:id|ls|pwd|whoami|uname)$", re.I)
# A server-side script as the name of a file an exploit uploads, creates or renames (`filename=x.php`,
# elFinder's `name=x.php:aaa`, a multipart file name); in a parameter that names a file, so Mutillidae's
# `page=home.php` is not one.
FILE_NAME = re.compile(rb"^(?:file_?name|name|new_?name|n|target_?name|dest(?:ination)?)$", re.I)
SCRIPT_FILE = re.compile(rb"\.(?:php[0-9]?|phtml|phar|jspx?|aspx?|ashx|asmx|cfml?|cgi|sh)(?::\w*)?$", re.I)
# Outside the path (where a crawler meets `/www.example.com/...` links): a host name an SSRF or redirect probe sends,
# alone or with a port, a path or a query; a loopback address.
PAYLOAD_HOST = re.compile(rb"^(?:www\.|localhost\b|127\.|0\.0\.0\.0|169\.254\.|\[::|::1?$)"
                          rb"|^[a-z0-9-]+(?:\.[a-z0-9-]+)*"
                          rb"\.(?:com|net|org|io|me|sh|fun|pro|site|online|xyz|dev|app|info|biz|co|cc|nl)"
                          rb"(?::\d+)?(?:[/?].*)?$", re.I)
# In the path: an open-redirect probe (a scheme or a second slash or backslash before the host), and anywhere the
# out-of-band interaction hosts nuclei sends.
PAYLOAD_PATH = re.compile(rb"^/{2,}|^/+\\|^/+https?:|\\@|[a-z]://", re.I)
OAST_HOST = re.compile(rb"\b(?:oast\.(?:me|fun|pro|live|site|online)|interact\.sh)\b", re.I)
# A URL or a protocol-relative host in a header that is not meant to hold one (X-Forwarded-Host, X-Forwarded-Prefix).
HEADER_URL = re.compile(rb"^\s*(?:[a-z][a-z0-9+.-]*:|//)", re.I)
# The sort links of a directory listing (Apache mod_autoindex, `?C=N;O=D`): a crawler follows them.
AUTOINDEX_SORT = re.compile(rb"^[NMSD](?:;O=[AD])?$|^[AD]$")
# Headers every client sends with ordinary values. Every other header is checked with the whole rule; these with the
# XSS rule, PAYLOAD_VALUE, OAST_HOST and the base64 rule (they may hold a URL, so not the host and URL rules).
STANDARD_HEADERS = frozenset({b"host", b"user-agent", b"accept", b"accept-language", b"accept-encoding",
                              b"connection", b"content-type", b"content-length", b"cache-control", b"pragma",
                              b"referer", b"origin", b"cookie", b"dnt", b"upgrade-insecure-requests", b"te",
                              b"authorization", b"x-requested-with", b"if-modified-since", b"if-none-match", b"range"})
# Injection tools: almost all of their requests carry a payload. None of their requests is set aside; their few
# crawl and baseline requests stay attacks, which errs against the model (decision 0016).
PAYLOAD_TOOLS = frozenset({"sqlmap", "ghauri", "commix"})

# Encodings a payload hides in: elFinder's volume prefix before a base64 path (`l1_Li4vLi4v...`), HTTP Basic
# credentials, a file name made of base64 (`<base64>.css`), and a percent encoding written with a tilde
# (`~27~20union~20select`).
VOLUME_PREFIX = re.compile(rb"^[a-z]\d+_")
BASIC = re.compile(rb"^basic\s+", re.I)
EXTENSION = re.compile(rb"\.[a-z]{2,4}$", re.I)
TILDE_HEX = re.compile(rb"~([0-9a-f]{2})", re.I)


def _decoded_payload(d):
    return bool(PAYLOAD_VALUE.search(d) or XSS_META.search(d) or XSS_URL.search(d) or OAST_HOST.search(d))


def _encoded_payload(v):
    """True when the value, one of its path segments, or the value without a volume prefix, a `Basic ` or a file
    extension decodes from base64 (raw-inflated where that works) to text that holds a payload; or when its
    tilde-hex decoding does. Trailing base64 padding is not trusted (`YGlkID4gdWtwaGUudHh0YA===`)."""
    for part in {v, VOLUME_PREFIX.sub(b"", v), BASIC.sub(b"", v), EXTENSION.sub(b"", v), *v.split(b"/")}:
        d, _opaque = _base64_text(part.rstrip(b"="))
        if d and _decoded_payload(d):
            return True
    if len(TILDE_HEX.findall(v)) >= 3:
        return _decoded_payload(TILDE_HEX.sub(lambda m: bytes([int(m.group(1), 16)]), v))
    return False


def payload(field, name=None, scripts=True):
    """True when the field's value carries something a payload of any class needs (issue #157). `name` is the
    preceding name field's value, for a value whose parameter name says what it holds. With scripts False, a
    server-side script's file name (an upload or a file parameter) does not count (`script_upload`)."""
    v = records.get_bytes(field, "decoded")
    kind = field["kind"]
    if kind in ("query", "query_name") and AUTOINDEX_SORT.match(v):
        return False
    if xss_payload(field) or PAYLOAD_VALUE.search(v) or OAST_HOST.search(v) or _encoded_payload(v):
        return True
    if kind == "header":
        if records.get_bytes(field, "name").lower() in STANDARD_HEADERS:
            return False
        return bool(PAYLOAD_HOST.search(v) or HEADER_URL.search(v))
    if kind.endswith("_name") and PAYLOAD_NAME.search(v):
        return True
    if scripts and kind == "multipart_filename" and SCRIPT_FILE.search(v):
        return True  # a server-side script uploaded: its name is in the request, whatever the file holds
    if name is not None and ((COMMAND_WORD.match(v) and COMMAND_NAME.match(name))
                             or (scripts and SCRIPT_FILE.search(v) and FILE_NAME.match(name))):
        return True
    return bool(PAYLOAD_PATH.search(v) if kind == "path" else PAYLOAD_HOST.search(v))


def carries_payload(rec, scripts=True):
    """True when any field of rec carries a payload (`payload`; scripts as there)."""
    name = None
    for f in rec["fields"]:
        if payload(f, name, scripts):
            return True
        name = records.get_bytes(f, "decoded") if f["kind"].endswith("_name") else None
    return False


def set_aside(rec):
    """None, or why a recorded attack request of any class is not scored as an attack: `payload_free` or
    `uninspected` (issue #157, the rule of issue #153 for every class). An xss request keeps the xss rule
    (`xss_set_aside`), so the xss basis does not move."""
    if rec["label"] == "xss":
        return xss_set_aside(rec)
    if rec["label"] == "benign" or rec.get("payload_fields") is not None or carries_payload(rec):
        return None
    return "uninspected" if _uninspected(rec) else "payload_free"


SET_ASIDE = ("payload_free", "uninspected")

# ------------------------------------------------------------- upload (decision 0018)

UPLOAD = "upload"


def script_upload(rec, tool):
    """True for a recorded attack request whose only payload is a server-side script's file name, in an upload or a
    file parameter (decision 0018 rule 1): it carries a payload, and none once script names stop counting
    (`payload` with scripts False). Never a request of an injection tool (PAYLOAD_TOOLS), as in decision 0016.
    The engine does not inspect a multipart file part (spec 3.2), so the attack, the file's contents, is never in
    the bytes it reads. On the per-template basis such a request is class `upload`, reported and never gated
    (`evaluate`); the current basis keeps it in its class."""
    if rec["label"] == "benign" or rec.get("payload_fields") is not None or tool in PAYLOAD_TOOLS:
        return False
    return carries_payload(rec) and not carries_payload(rec, scripts=False)


# ------------------------------------------------------------- recon (scanners)

# Tools whose payload-free requests are reconnaissance, not attacks: nikto asks for file names (random ones, backups,
# keys), ZAP's active scan crawls the target and probes it with local file names and empty values before it attacks.
RECON_TOOLS = frozenset({"nikto", "zap"})
RECON = "recon"


def recon(rec, tool):
    """True for a request of a scanner (RECON_TOOLS) that carries no payload and no upload: class `recon`."""
    return tool in RECON_TOOLS and set_aside(rec) == "payload_free"

# ------------------------------------------------------------- nuclei templates (issue #157)


# The tags of each tag run of the attack-lab driver (labs/attack/driver/drive.py NUCLEI_TAGS; a test keeps them
# equal) and the class each tag names. `injection` names a class only on a template with no other class tag.
NUCLEI_TAGS = {"sqli": "sqli", "xss": "xss", "cmdi": "rce,cmdi", "traversal": "lfi,traversal",
               "ssti": "ssti", "xxe": "xxe", "other_attack": "ssrf,redirect,injection,ldap,nosqli"}
NUCLEI_TAG_CLASSES = {t: c for c, ts in NUCLEI_TAGS.items() for t in ts.split(",")}
TEMPLATE_PATHS = pathlib.Path(__file__).resolve().parents[1] / "data" / "nuclei-template-paths.tsv"
CLASS_ORDER = tuple(NUCLEI_TAGS)


def nuclei_classes(tags):
    """The classes a nuclei template's tags name, in CLASS_ORDER."""
    found = {NUCLEI_TAG_CLASSES[t] for t in tags if t in NUCLEI_TAG_CLASSES and t != "injection"}
    if not found and "injection" in tags:
        found = {"other_attack"}
    return [c for c in CLASS_ORDER if c in found]


# What a payload of one class holds, to tell the classes of a template tagged with more than one apart (the matched
# step). Narrower than `payload`, which only asks whether a request carries any payload.
CLASS_PAYLOAD = {
    "sqli": re.compile(rb"['\"]|--|/\*|\b(?:union|select|sleep|benchmark|waitfor|pg_sleep|extractvalue|updatexml)\b"
                       rb"|\b(?:and|or)[\s+]+\d", re.I),
    "xss": re.compile(rb"[<>]|javascript:|\bon[a-z]{3,}\s*=|\b(?:alert|prompt|confirm)\s*[(`]", re.I),
    "cmdi": re.compile(rb"[;|`&]\s*[a-z/]|\$\(|\$\{IFS|\b(?:cat|whoami|uname|wget|curl|nslookup|ping|bash|sh|"
                       rb"powershell|cmd|echo)\b|\b(?:id|nohup)[\s+;|&]", re.I),
    "traversal": re.compile(rb"\.\./|\.\.\\|\.\.%2f|%2e%2e|/etc/|/proc/|win\.ini|system\.ini|boot\.ini|web-inf"
                            rb"|\bc:[\\/]", re.I),
    "ssti": re.compile(rb"\{\{|\$\{|#\{|%\{|\*\{|<%|\d{2,}\s*\*\s*\d{2,}", re.I),
    "xxe": re.compile(rb"<!entity|<!doctype|\bsystem\s+[\"']", re.I),
    "other_attack": re.compile(rb"[a-z][a-z0-9+.-]*://|^//|\b(?:localhost|127\.0\.0\.1|169\.254\.169\.254)\b"
                               rb"|oast\.|interact\.sh|\[\$[a-z]+\]|[{,]\s*\"\$[a-z]+\"\s*:|\*\)|\)\(", re.I),
}
# Headers every request carries: never the step's payload.
_COMMON_HEADERS = frozenset({b"host", b"user-agent", b"accept", b"accept-language", b"accept-encoding",
                             b"connection", b"content-type", b"content-length", b"cache-control", b"pragma"})


def _class_payload(cls, rec):
    rx = CLASS_PAYLOAD[cls]
    return any(rx.search(records.get_bytes(f, "decoded")) for f in rec["fields"]
               if f["kind"] != "header" or records.get_bytes(f, "name").lower() not in _COMMON_HEADERS)


def _pattern(p):
    lit = [re.escape(s) for s in p.split("{{}}")]
    return ".*".join(lit)


@functools.lru_cache(maxsize=None)
def _templates(path=TEMPLATE_PATHS):
    """{first path segment or None: [(compiled pattern, run classes, template classes)]} of the template table."""
    index = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                continue
            _tid, runs, classes, *paths = line.rstrip("\n").split("\t")
            entry_runs, entry_classes = frozenset(runs.split(",")), frozenset(c for c in classes.split(",") if c)
            for p in paths:
                if p != "/" and not p.replace("{{}}", "").strip("/"):
                    continue  # any path: says nothing about which template sent a request
                rx = re.compile(_pattern(p) + "$", re.S)
                first = p.lstrip("/").split("/", 1)[0]
                key = None if "{{}}" in first or not p.startswith("/") else first
                index.setdefault(key, []).append((rx, entry_runs, entry_classes))
    return index


def nuclei_candidates(rec, path=TEMPLATE_PATHS):
    """The classes of the templates the tag run of rec's label selects whose path matches rec's path."""
    req = next((records.get_bytes(f, "decoded") for f in rec["fields"] if f["kind"] == "path"), b"/")
    req = req.decode("utf-8", "replace")
    # A template path joined to a base URL that ends in a slash starts with `//`: matched with one slash as well.
    forms = {req, urllib.parse.unquote(req)}
    forms |= {re.sub(r"^/+", "/", r) for r in forms}
    first = req.lstrip("/").split("/", 1)[0]
    index = _templates(path)
    found = set()
    for rx, runs, classes in index.get(first, []) + index.get(None, []):
        if rec["label"] in runs and any(rx.match(r) for r in forms):
            found |= classes
    return found


def nuclei_label(rec, path=TEMPLATE_PATHS):
    """The class of a nuclei tag-run request by the templates that could have sent it (issue #157).

    The candidates are the templates the run's tags select whose path matches the request's. Their classes, C, are
    narrowed to those whose payload the request holds (CLASS_PAYLOAD), K: one class in K is the label; the run's
    class in K stays; several, `other_attack`. With K empty (a step that holds no payload, set aside later), the
    run's class stays when it is in C, else C's one class, else `other_attack`. No candidate: the run's class.
    """
    run = rec["label"]
    c = nuclei_candidates(rec, path)
    if not c:
        return run
    k = {x for x in c if _class_payload(x, rec)}
    if len(k) == 1:
        return next(iter(k))
    if run in k:
        return run
    if k:
        return "other_attack"
    if run in c:
        return run
    return next(iter(c)) if len(c) == 1 else "other_attack"


def evaluation_label(rec, tool, path=TEMPLATE_PATHS):
    """(class, reason) of a recorded attack request on the per-template basis (issue #157): the class it is scored
    as, and None, `payload_free`, `uninspected` or `recon` (a reported-only class, never in a gate)."""
    if rec["label"] == "benign" or rec.get("payload_fields") is not None:
        return rec["label"], None
    label = nuclei_label(rec, path) if tool == "nuclei-tags" else rec["label"]
    if tool in PAYLOAD_TOOLS:
        return label, None
    if recon(rec, tool):
        return RECON, RECON
    return label, set_aside(dict(rec, label=label))
