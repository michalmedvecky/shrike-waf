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
so a payload's own escapes decode exactly as they do in extract. augment
first turns every `+` of a payload into `%20` (`canonical`), because
extract decodes a payload as a query value, where `+` is a space (C5 G2),
while headers, cookies, JSON and paths have no plus rule: after that, the
payload's field decodes to the same bytes in every placement as in
extract. The rest
of the request (method, path, parameter, header or cookie name) is chosen
from small fixed lists by the caller's seeded random generator, so the
same payload, seed and placement always give the same request.
"""

import re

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


def canonical(payload):
    """The payload with `+` as `%20`: it decodes to what extract makes of it, in every location."""
    return payload.replace(b"+", b"%20")


def _header_value(payload):
    # Header values may hold spaces and obs-text, never CR, LF or NUL; nginx
    # strips spaces and tabs around a value, so those are escaped there.
    value = _pct(payload, frozenset(), keep_high=True, keep_space=True)
    core = value.strip(b" \t")
    lead = value[: len(value) - len(value.lstrip(b" \t"))]
    trail = value[len(lead) + len(core):] if core else b""
    return _pct(lead, frozenset()) + core + _pct(trail, frozenset())


def place(kind, payload, rng):
    """(method, target, headers, body, body_state, (field kind, field name, offset)) of payload at kind.

    The last item says which field of the normalised request holds the
    payload, which augment finds by kind and name, and where in its decoded
    value the payload starts (after the path prefix for `path`, else 0).
    """
    if kind == "query":
        name = rng.choice(PARAM_NAMES)
        target = rng.choice(PATHS) + b"?" + name + b"=" + _pct(payload, _QUERY)
        return b"GET", target, [HOST], b"", "none", ("query", name, 0)
    if kind == "form":
        name = rng.choice(PARAM_NAMES)
        headers = [HOST, (b"Content-Type", b"application/x-www-form-urlencoded")]
        return b"POST", rng.choice(PATHS), headers, name + b"=" + _pct(payload, _QUERY), "complete", ("form", name, 0)
    if kind == "json":
        name = rng.choice(PARAM_NAMES)
        body = b'{"' + name + b'":"' + _json_string(payload) + b'"}'
        return b"POST", rng.choice(PATHS), [HOST, (b"Content-Type", b"application/json")], body, "complete", ("json", name, 0)
    if kind == "header":
        name = rng.choice(HEADER_NAMES)
        return b"GET", rng.choice(PATHS), [HOST, (name, _header_value(payload))], b"", "none", ("header", name, 0)
    if kind == "cookie":
        name = rng.choice(COOKIE_NAMES)
        return b"GET", rng.choice(PATHS), [HOST, (b"Cookie", name + b"=" + _pct(payload, _COOKIE))], b"", "none", ("cookie", name, 0)
    if kind == "path":
        prefix = rng.choice(PATH_PREFIXES)
        return b"GET", prefix + _pct(payload, _PATH), [HOST], b"", "none", ("path", b"", len(prefix))
    raise ValueError(f"no placement for kind {kind!r}; placements are {', '.join(PLACEMENTS)}")


# Arm A (recorded cmdi values in more contexts, augment): a template is a (path, parameter name) pair taken from a
# benign train request. Only these two come from the template; the rest of the request is the fixed HOST and,
# for a body, its content type, as in `place`. augment checks that no template pair occurs in validation or test.
TEMPLATE_KINDS = ("query", "form", "json")
TEMPLATE_PATH = re.compile(rb"/[A-Za-z0-9/._~-]{0,200}")
TEMPLATE_NAME = re.compile(rb"[A-Za-z0-9_-]{1,32}")


def place_template(kind, payload, path, name):
    """As `place`, with the path and parameter name of a template; kind is one of TEMPLATE_KINDS."""
    if not TEMPLATE_PATH.fullmatch(path) or not TEMPLATE_NAME.fullmatch(name):
        raise ValueError(f"not a template: {path[:64]!r} {name[:64]!r}")
    if kind == "query":
        return b"GET", path + b"?" + name + b"=" + _pct(payload, _QUERY), [HOST], b"", "none", ("query", name, 0)
    if kind == "form":
        headers = [HOST, (b"Content-Type", b"application/x-www-form-urlencoded")]
        return b"POST", path, headers, name + b"=" + _pct(payload, _QUERY), "complete", ("form", name, 0)
    if kind == "json":
        body = b'{"' + name + b'":"' + _json_string(payload) + b'"}'
        return b"POST", path, [HOST, (b"Content-Type", b"application/json")], body, "complete", ("json", name, 0)
    raise ValueError(f"no template placement for kind {kind!r}; they are {', '.join(TEMPLATE_KINDS)}")
