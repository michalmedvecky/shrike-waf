"""Payload placement: a payload-list value inside a full request (augment, spec 10.2).

A payload list says what an attack looks like, not where it travels, and
extract decodes such a value as a query parameter value. To teach the model
the other location classes, augment places each training payload into a
request at each of PLACEMENTS and sends the request through the Rust
normaliser like any captured request, so the field, its kind and its
location token are what the engine would see.

The payload is written as an attacker would send it: only the bytes that
would break the location's syntax are percent-encoded, and the normaliser
decodes them again (contract C5, "Decoding"); `%` itself is never encoded,
so a payload's own escapes decode exactly as they do in extract. The rest
of the request (method, path, parameter, header or cookie name) is chosen
from small fixed lists by the caller's seeded random generator, so the
same payload, seed and placement always give the same request.
"""

PLACEMENTS = ("query", "form", "json", "header", "cookie", "path")

PATHS = (b"/", b"/search", b"/index.php", b"/api/items", b"/login", b"/view")
PARAM_NAMES = (b"q", b"id", b"search", b"name", b"comment", b"page", b"file", b"redirect")
HEADER_NAMES = (b"User-Agent", b"Referer", b"X-Forwarded-For", b"Accept-Language", b"X-Requested-With")
COOKIE_NAMES = (b"session", b"lang", b"pref", b"theme")
PATH_PREFIXES = (b"/item/", b"/files/", b"/user/", b"/docs/", b"/")
HOST = (b"Host", b"app.test")

# Bytes escaped in each location, besides controls, space and bytes at or
# above 0x80 (except where noted): what would end or split the value.
_QUERY = frozenset(b"&#+=")
_COOKIE = frozenset(b';,"\\')
_PATH = frozenset(b"?#")


def _pct(data, unsafe, keep_high=False, keep_space=False):
    out = bytearray()
    for b in data:
        if (b < 0x20 or b == 0x7F or b in unsafe or (b == 0x20 and not keep_space)
                or (b > 0x7F and not keep_high)):
            out += b"%%%02X" % b
        else:
            out.append(b)
    return bytes(out)


def _json_string(data):
    out = bytearray()
    for b in data:
        if b in (0x22, 0x5C):
            out += b"\\" + bytes([b])
        elif b < 0x20:
            out += b"\\u%04x" % b
        else:
            out.append(b)  # bytes at or above 0x80 are kept as they are (C5, JSON)
    return bytes(out)


def place(kind, payload, rng):
    """(method, target, headers, body, body_state, (field kind, field name)) of payload at kind.

    The last item says which field of the normalised request holds the
    payload; augment finds it by kind and name.
    """
    if kind == "query":
        name = rng.choice(PARAM_NAMES)
        target = rng.choice(PATHS) + b"?" + name + b"=" + _pct(payload, _QUERY)
        return b"GET", target, [HOST], b"", "none", ("query", name)
    if kind == "form":
        name = rng.choice(PARAM_NAMES)
        headers = [HOST, (b"Content-Type", b"application/x-www-form-urlencoded")]
        return b"POST", rng.choice(PATHS), headers, name + b"=" + _pct(payload, _QUERY), "complete", ("form", name)
    if kind == "json":
        name = rng.choice(PARAM_NAMES)
        body = b'{"' + name + b'":"' + _json_string(payload) + b'"}'
        return b"POST", rng.choice(PATHS), [HOST, (b"Content-Type", b"application/json")], body, "complete", ("json", name)
    if kind == "header":
        name = rng.choice(HEADER_NAMES)
        # Header values may hold spaces and obs-text, never CR, LF or NUL.
        value = _pct(payload, frozenset(), keep_high=True, keep_space=True)
        return b"GET", rng.choice(PATHS), [HOST, (name, value)], b"", "none", ("header", name)
    if kind == "cookie":
        name = rng.choice(COOKIE_NAMES)
        return b"GET", rng.choice(PATHS), [HOST, (b"Cookie", name + b"=" + _pct(payload, _COOKIE))], b"", "none", ("cookie", name)
    if kind == "path":
        return b"GET", rng.choice(PATH_PREFIXES) + _pct(payload, _PATH), [HOST], b"", "none", ("path", b"")
    raise ValueError(f"no placement for kind {kind!r}; placements are {', '.join(PLACEMENTS)}")
