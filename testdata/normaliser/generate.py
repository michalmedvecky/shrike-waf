#!/usr/bin/env python3
"""Writes the normaliser golden vectors in testdata/normaliser/vectors.

Each case below is a request and the exact field list the normaliser must
produce for it, written out by hand from contract C5
(dev-docs/contracts/normaliser.md), not computed by a second normaliser. The
format of the files is described in README.md next to this script.

Usage: python3 testdata/normaliser/generate.py [output directory]
(standard library only)

The generator removes and rewrites every *.json file in vectors/ under the
output directory, by default the directory of this script. Change a case
here, never in the JSON files: CI regenerates them and fails if they differ
(scripts/check golden).
"""

import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent

# Keep in step with NORMALISER_VERSION in crates/shrike-core. Raising it means
# every model bundle must be retrained (spec 3.2, 9.3).
NORMALISER_VERSION = 3

KIND_IDS = {
    "path": 0, "query": 1, "query_name": 2, "header": 3, "cookie": 4,
    "form": 5, "form_name": 6, "json": 7, "json_name": 8, "multipart": 9,
    "body_raw": 10, "cookie_name": 11, "multipart_name": 12,
    "multipart_filename": 13,
}

MAX_FIELDS = 512


class Rep:
    """A byte string made of `text` repeated `count` times."""

    def __init__(self, text, count):
        self.text, self.count = text, count


def b(v):
    """The bytes of a value: str (UTF-8), bytes, or Rep."""
    if isinstance(v, str):
        return v.encode()
    if isinstance(v, Rep):
        return v.text.encode() * v.count
    return v


def j(v):
    """The JSON form of a byte value (README.md, "Bytes")."""
    if isinstance(v, Rep):
        return {"repeat": v.text, "count": v.count}
    data = b(v)
    try:
        return data.decode()
    except UnicodeDecodeError:
        return {"hex": data.hex()}


def f(kind, name, raw, decoded=None, value=None, span=None):
    """An expected field; `decoded` defaults to `raw`.

    `value`: for `json_name`, the text of the key's whole value as written;
    for `multipart_filename`, the part's content (C5 "Raw spans"). `span`:
    the raw span written out by hand as `(source, start, end)` or
    `("header", index, start, end)`, for fields the locator below cannot
    place (empty raw bytes, overflow fields outside the body).
    """
    return (kind, name, raw, raw if decoded is None else decoded, value, span)


SKIPPED = {"host", "content-length", "connection", "accept-encoding",
           "transfer-encoding", "keep-alive", "te", "trailer", "upgrade",
           "proxy-connection"}
TARGET_KINDS = {"path", "query_name", "query"}
HEADER_KINDS = {"header", "cookie_name", "cookie"}


def spans(target, headers, body, fields):
    """The `span` of each field (README.md, "Spans").

    Each field's raw bytes are located by a forward search in its source,
    starting where the previous field of that source ended: the target for
    path and query fields, the header the field belongs to (header fields
    take the next header that is neither skipped nor a Cookie header, cookie
    fields their Cookie header), the body for body fields. Searches are
    anchored on the syntax around the bytes (quotes for JSON, `name=` and
    `filename=` for multipart, the blank line before multipart content), so
    that a short value is not found inside a longer one. Fields that cannot
    be found this way carry their span written out by hand.
    """
    target, body = b(target), b(body)
    hvals = [b(v) for _, v in headers]
    hnames = [b(n).decode("latin-1").lower() for n, _ in headers]
    out = []
    t_cur, b_cur = 0, 0
    hp, cookie, c_cur = 0, None, 0
    for kind, _name, raw, _dec, value, hand in fields:
        raw = b(raw)
        span = {}
        if hand is not None:
            if hand[0] == "header":
                _, idx, start, end = hand
                span = {"source": "header", "header": idx}
                if kind in ("cookie_name", "cookie"):
                    cookie, c_cur, hp = idx, end, idx + 1
            else:
                source, start, end = hand
                span = {"source": source}
                if source == "target":
                    t_cur = end
                else:
                    b_cur = end
        elif kind in TARGET_KINDS:
            assert raw or kind == "path", ("empty raw needs a hand span", kind)
            start = 0 if kind == "path" else target.index(raw, t_cur)
            end = start + len(raw)
            t_cur = end
            span = {"source": "target"}
        elif kind == "header":
            while hnames[hp] in SKIPPED or hnames[hp] == "cookie":
                hp += 1
            idx, start, end = hp, 0, len(hvals[hp])
            hp, cookie = hp + 1, None
            span = {"source": "header", "header": idx}
        elif kind in HEADER_KINDS:
            assert raw, ("empty raw needs a hand span", kind)
            if cookie is None or hvals[cookie].find(raw, c_cur) < 0:
                while hnames[hp] != "cookie":
                    hp += 1
                cookie, c_cur, hp = hp, 0, hp + 1
            start = hvals[cookie].index(raw, c_cur)
            end = c_cur = start + len(raw)
            span = {"source": "header", "header": cookie}
        else:
            if kind in ("json", "json_name"):
                start = body.index(b'"' + raw + b'"', b_cur) + 1
            elif kind == "multipart_name":
                m = re.compile(rb'[; ]name="?' + re.escape(raw)).search(body, b_cur)
                start = m.end() - len(raw)
            elif kind == "multipart_filename":
                m = re.compile(rb'filename\*?="?' + re.escape(raw)).search(body, b_cur)
                start = m.end() - len(raw)
            elif kind == "multipart":
                start = body.index(b"\r\n\r\n", b_cur) + 4
                assert body.startswith(raw, start), raw
            else:
                assert raw, ("empty raw needs a hand span", kind)
                start = body.index(raw, b_cur)
            end = start + len(raw)
            span = {"source": "body"}
            b_cur = end
        if kind == "multipart_filename":
            # The content follows the part headers.
            vs = body.index(b"\r\n\r\n", end) + 4
            assert body.startswith(b(value), vs), value
            span["value"] = [vs, vs + len(b(value))]
        elif kind == "json_name" and value is not None:
            # After the closing quote, spaces and the colon.
            vs = end + 1
            while body[vs:vs + 1] in (b" ", b"\t", b"\r", b"\n", b":"):
                vs += 1
            assert body.startswith(b(value), vs), value
            span["value"] = [vs, vs + len(b(value))]
        span["raw"] = [start, end]
        span = {k: span[k] for k in ("source", "header", "raw", "value") if k in span}
        out.append(span)
    return out


PATH_ROOT = f("path", "", "/")

CASES = []


def case(name, description, target, fields, headers=(), body=None,
         body_state=None, partial=False, method="POST"):
    if body_state is None:
        body_state = "none" if body is None else "complete"
    if body is None:
        method = "GET" if method == "POST" else method
    assert len(fields) <= MAX_FIELDS, name
    field_spans = spans(target, headers, b"" if body is None else body, fields)
    CASES.append({
        "name": name,
        "description": description,
        "normaliser_version": NORMALISER_VERSION,
        "request": {
            "method": method,
            "target": j(target),
            "headers": [[j(n), j(v)] for n, v in headers],
            "body": j(b"" if body is None else body),
            "body_state": body_state,
        },
        "partial_parse": partial,
        "fields": [
            {"kind": k, "kind_id": KIND_IDS[k], "name": j(n), "raw": j(r),
             "decoded": j(d), "span": sp}
            for (k, n, r, d, _v, _s), sp in zip(fields, field_spans)
        ],
    })


def header(name, value, decoded=None):
    return f("header", name, value, decoded)


# --- path -------------------------------------------------------------------

case("path-only", "a path without query is one path field", "/index.html",
     [f("path", "", "/index.html")])
case("path-empty", "the path field is always present, even when empty", "",
     [f("path", "", "")])
case("path-asterisk", "an asterisk-form target is the path", "*",
     [f("path", "", "*")])
case("path-absolute-form",
     "an absolute-form target is taken as it is: scheme and authority stay in "
     "the path, so a path exception can never match it",
     "http://example.com/a?b=1",
     [f("path", "", "http://example.com/a"), f("query_name", "b", "b"),
      f("query", "b", "1")])
case("path-dot-dot", "dot segments are never resolved (issue #49)", "/a/../b",
     [f("path", "", "/a/../b")])
case("path-dot-dot-encoded",
     "encoded dot segments decode to visible dot segments (issue #49)",
     "/a/%2e%2e/b", [f("path", "", "/a/%2e%2e/b", "/a/../b")])
case("path-dot-dot-double-encoded",
     "double-encoded dot segments decode in two rounds to visible dot segments "
     "(issue #49)",
     "/a/%252e%252e/b", [f("path", "", "/a/%252e%252e/b", "/a/../b")])
case("path-dot", "a single-dot segment stays (issue #49)", "/a/./b",
     [f("path", "", "/a/./b")])
case("path-encoded-slash",
     "an encoded slash decodes to a slash, which can form dot segments",
     "/a%2f..%2fb", [f("path", "", "/a%2f..%2fb", "/a/../b")])
case("path-backslash-and-double-slash",
     "backslashes and repeated slashes are kept", "/a\\..\\b//c",
     [f("path", "", "/a\\..\\b//c")])
case("path-plus-kept", "plus is a space only in query and form values",
     "/a+b%20c", [f("path", "", "/a+b%20c", "/a+b c")])
case("path-invalid-utf8",
     "invalid UTF-8, raw or percent-encoded, is kept as bytes",
     b"/\xff\xfe%c3%28", [f("path", "", b"/\xff\xfe%c3%28", b"/\xff\xfe\xc3\x28")])
case("path-escape-left",
     "an escape left after three decoding rounds sets partial_parse: a "
     "backend that decodes once more sees a dot segment",
     "/health/%2525252e%2525252e/admin",
     [f("path", "", "/health/%2525252e%2525252e/admin", "/health/%2e%2e/admin")],
     partial=True)
case("path-no-folding",
     "no case folding and no Unicode normalisation beyond fullwidth ASCII", "/%41%61/e%CC%81/%C3%A9",
     [f("path", "", "/%41%61/e%CC%81/%C3%A9", "/Aa/e\u0301/\u00e9")])

# --- decoding ---------------------------------------------------------------

case("decode-three-rounds",
     "percent-decoding repeats until nothing changes, at most three rounds",
     "/?a=%252527&b=%252525zz",
     [PATH_ROOT, f("query_name", "a", "a"), f("query", "a", "%252527", "'"),
      f("query_name", "b", "b"), f("query", "b", "%252525zz", "%zz")])
case("decode-escape-left",
     "an escape left after three rounds stays and sets partial_parse",
     "/?b=%25252527",
     [PATH_ROOT, f("query_name", "b", "b"), f("query", "b", "%25252527", "%27")],
     partial=True)
case("decode-invalid-escapes", "invalid escapes are kept literally",
     "/?x=%zz%4%%41&y=%",
     [PATH_ROOT, f("query_name", "x", "x"), f("query", "x", "%zz%4%%41", "%zz%4%A"),
      f("query_name", "y", "y"), f("query", "y", "%")])
case("decode-plus-once",
     "in query values plus becomes a space once, before percent-decoding; a "
     "decoded plus stays a plus",
     "/?q=a+b%2Bc+%252B",
     [PATH_ROOT, f("query_name", "q", "q"), f("query", "q", "a+b%2Bc+%252B", "a b+c +")])

# Fullwidth ASCII folds to ASCII, after percent-decoding (decision 0021).
case("fold-fullwidth-raw",
     "fullwidth ASCII (U+FF01 to U+FF5E) and the ideographic space (U+3000) "
     "fold to ASCII in names and values, raw or percent-encoded",
     "/\uff41\uff44\uff4d\uff49\uff4e?\uff51=\uff1cscript\uff1e&r=%EF%BC%87%E3%80%80OR%E3%80%801%EF%BC%9D1",
     [f("path", "", "/\uff41\uff44\uff4d\uff49\uff4e", "/admin"),
      f("query_name", "q", "\uff51", "q"),
      f("query", "q", "\uff1cscript\uff1e", "<script>"),
      f("query_name", "r", "r"),
      f("query", "r", "%EF%BC%87%E3%80%80OR%E3%80%801%EF%BC%9D1", "' OR 1=1")])
case("fold-fullwidth-after-decoding",
     "folding comes after every percent-decoding round, once: a double-encoded "
     "form folds, an escape made of fullwidth characters stays an escape, and "
     "a fullwidth plus stays a plus",
     "/?a=%25EF%25BC%258E%25EF%25BC%258E&b=\uff05\uff12\uff17&c=1\uff0b1",
     [PATH_ROOT, f("query_name", "a", "a"),
      f("query", "a", "%25EF%25BC%258E%25EF%25BC%258E", ".."),
      f("query_name", "b", "b"), f("query", "b", "\uff05\uff12\uff17", "%27"),
      f("query_name", "c", "c"), f("query", "c", "1\uff0b1", "1+1")])
case("fold-fullwidth-only",
     "nothing else is folded: the code points next to the range, halfwidth "
     "and other compatibility forms, and invalid UTF-8 around a fullwidth form",
     b"/?x=%EF%BC%80%EF%BD%9F%EF%BD%A1%EF%AC%81%E2%91%A0&y=%E0%EF%BC%81%BC%81",
     [PATH_ROOT, f("query_name", "x", "x"),
      f("query", "x", "%EF%BC%80%EF%BD%9F%EF%BD%A1%EF%AC%81%E2%91%A0",
        "\uff00\uff5f\uff61\ufb01\u2460"),
      f("query_name", "y", "y"),
      f("query", "y", "%E0%EF%BC%81%BC%81", b"\xe0!\xbc\x81")])
case("fold-fullwidth-duplicate-name",
     "names compare after folding, so a fullwidth name repeats its ASCII twin "
     "and sets partial_parse",
     "/?id=1&\uff49\uff44=2",
     [PATH_ROOT, f("query_name", "id", "id"), f("query", "id", "1"),
      f("query_name", "id", "\uff49\uff44", "id"), f("query", "id", "2")],
     partial=True)

# --- query ------------------------------------------------------------------

case("query-edge-pairs",
     "empty pairs are skipped, a pair without = has an empty value, only the "
     "first = splits, and ; is not a separator",
     "/?flag&&a=&=v&b=1=2&c=1;d=2&",
     [PATH_ROOT,
      f("query_name", "flag", "flag"), f("query", "flag", "", span=("target", 6, 6)),
      f("query_name", "a", "a"), f("query", "a", "", span=("target", 10, 10)),
      f("query_name", "", "", span=("target", 11, 11)), f("query", "", "v"),
      f("query_name", "b", "b"), f("query", "b", "1=2"),
      f("query_name", "c", "c"), f("query", "c", "1;d=2")])
case("query-empty", "a lone ? or only separators give no query fields",
     "/?&&", [PATH_ROOT])
case("query-duplicates",
     "repeated parameters are all kept, in order, and set partial_parse "
     "(spec 12.1); names compare as decoded bytes, with case",
     "/?a=1&a=2&A=3",
     [PATH_ROOT, f("query_name", "a", "a"), f("query", "a", "1"),
      f("query_name", "a", "a"), f("query", "a", "2"),
      f("query_name", "A", "A"), f("query", "A", "3")],
     partial=True)
case("query-names-decoded",
     "parameter names are decoded like values and name both fields",
     "/?a%5B%5D=1&b+c=2",
     [PATH_ROOT, f("query_name", "a[]", "a%5B%5D", "a[]"), f("query", "a[]", "1"),
      f("query_name", "b c", "b+c", "b c"), f("query", "b c", "2")])

# --- headers and cookies ----------------------------------------------------

case("headers-basic",
     "transport headers are skipped, the rest keep order, case and repeats, "
     "and values are percent-decoded",
     "/",
     [PATH_ROOT, header("User-Agent", "Mozilla/5.0"), header("Accept", "*/*"),
      header("Referer", "http://x/?q=%27", "http://x/?q='"),
      header("x-custom", "a+b"), header("X-Dup", "1"), header("X-Dup", "2")],
     headers=[("Host", "example.com"), ("User-Agent", "Mozilla/5.0"),
              ("Accept", "*/*"), ("Content-Length", "0"),
              ("Connection", "keep-alive"), ("Accept-Encoding", "gzip"),
              ("Transfer-Encoding", "chunked"), ("Keep-Alive", "300"),
              ("TE", "trailers"), ("Trailer", "X"), ("Upgrade", "h2c"),
              ("Proxy-Connection", "close"),
              ("Referer", "http://x/?q=%27"), ("x-custom", "a+b"),
              ("X-Dup", "1"), ("X-Dup", "2"), ("HOST", "again")])
case("headers-name-decoded", "header names are decoded like values", "/",
     [PATH_ROOT, header("X-AA", "v")], headers=[("X-A%41", "v")])
case("cookies",
     "Cookie headers become cookie_name and cookie fields in their place: "
     "pairs split on ;, spaces trimmed, a pair without = has an empty name, "
     "no plus rule",
     "/",
     [PATH_ROOT, f("cookie_name", "a", "a"), f("cookie", "a", "1"),
      f("cookie_name", "b", "b"), f("cookie", "b", "%27x", "'x"),
      f("cookie_name", "", "", span=("header", 0, 13, 13)), f("cookie", "", "c"),
      f("cookie_name", "e", "e"), f("cookie", "e", '"q"'),
      f("cookie_name", "f", "f"), f("cookie", "f", "g"),
      f("cookie_name", "p", "p"), f("cookie", "p", "a+b"),
      header("X-Mid", "m"),
      f("cookie_name", "h1", "h%31", "h1"), f("cookie", "h1", "2")],
     headers=[("Cookie", 'a=1; b=%27x; c ;e="q" ;; f = g ;p=a+b'),
              ("X-Mid", "m"), ("cookie", "h%31=2")])
case("cookies-duplicates",
     "a cookie name repeated, in one Cookie header or across several, sets "
     "partial_parse (spec 12.1)",
     "/",
     [PATH_ROOT, f("cookie_name", "a", "a"), f("cookie", "a", "1"),
      f("cookie_name", "b", "b"), f("cookie", "b", "2"),
      f("cookie_name", "a", "a"), f("cookie", "a", "3")],
     headers=[("Cookie", "a=1"), ("Cookie", "b=2; a=3")], partial=True)

# --- form bodies ------------------------------------------------------------

FORM = ("Content-Type", "application/x-www-form-urlencoded")
FORM_H = header(*FORM)

case("form-body", "a urlencoded body gives form_name and form fields", "/login",
     [f("path", "", "/login"), FORM_H,
      f("form_name", "user", "user"), f("form", "user", "alice"),
      f("form_name", "comment", "comment"),
      f("form", "comment", "1%27+OR+1%3D1--", "1' OR 1=1--"),
      f("form_name", "empty", "empty"), f("form", "empty", "", span=("body", 41, 41))],
     headers=[FORM], body="user=alice&comment=1%27+OR+1%3D1--&empty=")
case("form-content-type-case-and-params",
     "the media type compares without case; parameters are ignored", "/",
     [PATH_ROOT,
      header("content-type", "Application/X-WWW-Form-Urlencoded ; charset=UTF-8"),
      f("form_name", "a", "a"), f("form", "a", "1")],
     headers=[("content-type", "Application/X-WWW-Form-Urlencoded ; charset=UTF-8")],
     body="a=1")
case("form-charset",
     "a charset other than utf-8, us-ascii or iso-8859-1 sets partial_parse: "
     "ASP.NET decodes ibm037 (EBCDIC) bodies",
     "/",
     [PATH_ROOT,
      header("Content-Type", "application/x-www-form-urlencoded; charset=ibm037"),
      f("form_name", b"\x81", b"\x81"), f("form", b"\x81", b"\xf1")],
     headers=[("Content-Type", "application/x-www-form-urlencoded; charset=ibm037")],
     body=b"\x81=\xf1", partial=True)
case("form-content-encoding",
     "any Content-Encoding other than identity sets partial_parse: the fields "
     "are split from the coded bytes",
     "/",
     [PATH_ROOT, FORM_H, header("Content-Encoding", "gzip"),
      f("form_name", "a", "a"), f("form", "a", "1")],
     headers=[FORM, ("Content-Encoding", "gzip")], body="a=1", partial=True)
case("form-duplicates", "a repeated form name sets partial_parse", "/",
     [PATH_ROOT, FORM_H, f("form_name", "a", "a"), f("form", "a", "1"),
      f("form_name", "a", "a"), f("form", "a", "2")],
     headers=[FORM], body="a=1&a=2", partial=True)
case("form-media-type-comma",
     "PHP cuts the media type at ; , or a space, so a type followed by , or "
     "a space is ambiguous: one body_raw field and partial_parse",
     "/",
     [PATH_ROOT, header("Content-Type", "application/x-www-form-urlencoded,x"),
      f("body_raw", "", "a=1")],
     headers=[("Content-Type", "application/x-www-form-urlencoded,x")],
     body="a=1", partial=True)
case("form-truncated",
     "a truncated form body is split as far as it goes, without partial_parse",
     "/",
     [PATH_ROOT, FORM_H, f("form_name", "a", "a"), f("form", "a", "1"),
      f("form_name", "b", "b"), f("form", "b", "xy")],
     headers=[FORM], body="a=1&b=xy", body_state="truncated")

# --- JSON bodies ------------------------------------------------------------

JSON = ("Content-Type", "application/json")
JSON_H = header(*JSON)


def json_case(name, description, body, fields, partial=False,
              body_state=None, content_type=JSON):
    case(name, description, "/api",
         [f("path", "", "/api"), header(*content_type)] + fields,
         headers=[content_type], body=body, body_state=body_state,
         partial=partial)


json_case("fold-fullwidth-json",
          "JSON escapes resolve first, then fullwidth forms fold, in keys and "
          "strings",
          '{"\\uff55ser":"\\uff07 \uff35\uff2e\uff29\uff2f\uff2e\u3000SELECT"}',
          [f("json_name", "user", "\\uff55ser", "user",
             value='"\\uff07 \uff35\uff2e\uff29\uff2f\uff2e\u3000SELECT"'),
           f("json", "user", "\\uff07 \uff35\uff2e\uff29\uff2f\uff2e\u3000SELECT",
             "' UNION SELECT")])
json_case("json-nested",
          "every key is a json_name field and every string leaf a json field, "
          "named by its path; numbers, booleans and null give no field",
          '{"user":{"name":"O\'Brien","tags":["a","b"],"age":3,"ok":true,'
          '"n":null,"address":[{"city":"X"}]}}',
          [f("json_name", "user", "user",
             value='{"name":"O\'Brien","tags":["a","b"],"age":3,"ok":true,'
                   '"n":null,"address":[{"city":"X"}]}'),
           f("json_name", "user.name", "name", value='"O\'Brien"'),
           f("json", "user.name", "O'Brien"),
           f("json_name", "user.tags", "tags", value='["a","b"]'),
           f("json", "user.tags[0]", "a"), f("json", "user.tags[1]", "b"),
           f("json_name", "user.age", "age", value="3"),
           f("json_name", "user.ok", "ok", value="true"),
           f("json_name", "user.n", "n", value="null"),
           f("json_name", "user.address", "address", value='[{"city":"X"}]'),
           f("json_name", "user.address[0].city", "city", value='"X"'),
           f("json", "user.address[0].city", "X")])
json_case("json-escapes",
          "JSON escapes are resolved, surrogate pairs become UTF-8, then "
          "percent-decoding applies",
          '{"a":"\\u0027 OR 1=1--","b":"\\ud83d\\ude00","c":"%2527",'
          '"d":"\\"\\\\\\/\\n"}',
          [f("json_name", "a", "a", value='"\\u0027 OR 1=1--"'),
           f("json", "a", "\\u0027 OR 1=1--", "' OR 1=1--"),
           f("json_name", "b", "b", value='"\\ud83d\\ude00"'),
           f("json", "b", "\\ud83d\\ude00", "\U0001F600"),
           f("json_name", "c", "c", value='"%2527"'), f("json", "c", "%2527", "'"),
           f("json_name", "d", "d", value='"\\"\\\\\\/\\n"'),
           f("json", "d", '\\"\\\\\\/\\n', '"\\/\n')])
json_case("json-lone-surrogate",
          "a lone surrogate escape is kept literally and sets partial_parse",
          '{"a":"x\\udc00y"}',
          [f("json_name", "a", "a", value='"x\\udc00y"'), f("json", "a", "x\\udc00y")],
          partial=True)
json_case("json-duplicate-keys",
          "a repeated key in one object is kept and sets partial_parse",
          '{"a":"1","a":"2"}',
          [f("json_name", "a", "a", value='"1"'), f("json", "a", "1"),
           f("json_name", "a", "a", value='"2"'), f("json", "a", "2")], partial=True)
json_case("json-same-key-different-objects",
          "the same key in different objects is not a duplicate",
          '{"x":{"a":"1"},"y":{"a":"2"}}',
          [f("json_name", "x", "x", value='{"a":"1"}'),
           f("json_name", "x.a", "a", value='"1"'), f("json", "x.a", "1"),
           f("json_name", "y", "y", value='{"a":"2"}'),
           f("json_name", "y.a", "a", value='"2"'), f("json", "y.a", "2")])
json_case("json-root-string", "a string at the root has an empty name",
          ' "abc" ', [f("json", "", "abc")])
json_case("json-root-array", "array elements are named by index",
          '["a",["b"],{"c":"d"}]',
          [f("json", "[0]", "a"), f("json", "[1][0]", "b"),
           f("json_name", "[2].c", "c", value='"d"'), f("json", "[2].c", "d")])
json_case("json-key-quoted",
          "a key holding . [ ] \" or \\, or an empty key, is written as "
          "[\"key\"] with \" and \\ escaped, so it cannot be mistaken for a "
          "nested path",
          '{"a.b":{"c":"1"},"":"2","q\\"[":"3"}',
          [f("json_name", '["a.b"]', "a.b", value='{"c":"1"}'),
           f("json_name", '["a.b"].c', "c", value='"1"'),
           f("json", '["a.b"].c', "1"),
           f("json_name", '[""]', "", value='"2"', span=("body", 18, 18)),
           f("json", '[""]', "2"),
           f("json_name", '["q\\"["]', 'q\\"[', 'q"[', value='"3"'),
           f("json", '["q\\"["]', "3")])
json_case("json-key-nested",
          "plain keys are joined with dots: {\"a\":{\"b\":..}} is a.b, and "
          "{\"a.b\":..} is [\"a.b\"]",
          '{"a":{"b":"1"},"a.b":"2","x":[{"y.z":"3"}]}',
          [f("json_name", "a", "a", value='{"b":"1"}'),
           f("json_name", "a.b", "b", value='"1"'),
           f("json", "a.b", "1"),
           f("json_name", '["a.b"]', "a.b", value='"2"'), f("json", '["a.b"]', "2"),
           f("json_name", "x", "x", value='[{"y.z":"3"}]'),
           f("json_name", 'x[0]["y.z"]', "y.z", value='"3"'),
           f("json", 'x[0]["y.z"]', "3")])
json_case("json-scalars-no-fields",
          "valid numbers, booleans, null and empty containers give no field",
          '{"n":-1.5e+3,"t":true,"f":false,"z":null,"e":[],"o":{}}',
          [f("json_name", "n", "n", value="-1.5e+3"),
           f("json_name", "t", "t", value="true"),
           f("json_name", "f", "f", value="false"),
           f("json_name", "z", "z", value="null"),
           f("json_name", "e", "e", value="[]"),
           f("json_name", "o", "o", value="{}")])
json_case("json-malformed",
          "on a syntax error the data from the bad token on is one body_raw "
          "field and partial_parse is set",
          '{"a":"x", b}',
          [f("json_name", "a", "a", value='"x"'), f("json", "a", "x"),
           f("body_raw", "", "b}")],
          partial=True)
json_case("json-truncated",
          "a string cut by a truncated body is kept whole in body_raw",
          '{"a":"long valu',
          [f("json_name", "a", "a"), f("body_raw", "", '"long valu')],
          partial=True, body_state="truncated")
json_case("json-trailing-data",
          "data after the root value is one body_raw field",
          '{"a":"1"} {"b":"2"}',
          [f("json_name", "a", "a", value='"1"'), f("json", "a", "1"),
           f("body_raw", "", '{"b":"2"}')], partial=True)
json_case("json-control-character",
          "a raw control character inside a string is a syntax error",
          '{"a":"x\ty"}',
          [f("json_name", "a", "a"), f("body_raw", "", '"x\ty"}')], partial=True)
json_case("json-invalid-utf8-kept",
          "bytes that are not UTF-8 inside a string are kept",
          b'{"a":"\xff"}',
          [f("json_name", "a", "a", value=b'"\xff"'), f("json", "a", b"\xff")])
json_case("json-depth-32", "32 nested containers are split into fields",
          "[" * 32 + '"x"' + "]" * 32, [f("json", "[0]" * 32, "x")])
json_case("json-depth-33",
          "the 33rd nested container and everything after it is one body_raw "
          "field",
          "[" * 33 + '"x"' + "]" * 33,
          [f("body_raw", "", '["x"' + "]" * 33)], partial=True)
json_case("json-content-type-suffix", "a +json media type is JSON",
          '{"a":"1"}', [f("json_name", "a", "a", value='"1"'), f("json", "a", "1")],
          content_type=("Content-Type", "application/merge-patch+json"))

# --- multipart bodies -------------------------------------------------------


def mp_case(name, description, body, fields, partial=False, body_state=None,
            content_type="multipart/form-data; boundary=XyZ"):
    ct = ("Content-Type", content_type)
    case(name, description, "/upload",
         [f("path", "", "/upload"), header(*ct)] + fields,
         headers=[ct], body=body, body_state=body_state, partial=partial)


def mp_name(name, raw=None):
    return f("multipart_name", name, name if raw is None else raw, name)


mp_case("multipart-basic",
        "every part gives multipart_name; a text part then its content, a "
        "file part its filename; file contents are not inspected",
        "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n"
        "1%27 OR 1=1\r\n"
        "--XyZ\r\nContent-Disposition: form-data; name=\"file\"; "
        "filename=\"shell%2ephp\"\r\nContent-Type: application/x-php\r\n\r\n"
        "<?php system($_GET['c']); ?>\r\n--XyZ--\r\n",
        [mp_name("title"), f("multipart", "title", "1%27 OR 1=1", "1' OR 1=1"),
         mp_name("file"),
         f("multipart_filename", "file", "shell%2ephp", "shell.php",
           value="<?php system($_GET['c']); ?>")])
mp_case("multipart-quoted-boundary",
        "a quoted boundary works; a blank preamble and epilogue are fine",
        "\r\n--a=b\r\ncontent-disposition: form-data; name=x\r\n"
        "\r\nv\r\n--a=b--\r\n\r\n",
        [mp_name("x"), f("multipart", "x", "v")],
        content_type='multipart/form-data; boundary="a=b"')
mp_case("multipart-chrome-boundary",
        "the word boundary inside the boundary value is not ambiguous",
        "------WebKitFormBoundaryx7\r\nContent-Disposition: form-data; "
        "name=a\r\n\r\nv\r\n------WebKitFormBoundaryx7--\r\n",
        [mp_name("a"), f("multipart", "a", "v")],
        content_type="multipart/form-data; boundary=----WebKitFormBoundaryx7")
MP_Q = "Content-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1--"
MP_FILE = ("Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\""
           "\r\n\r\n")
for name, description, body in [
    ("multipart-preamble",
     "a preamble that is not blank makes the whole body one body_raw field: "
     "PHP looks for the first delimiter line anywhere in it",
     "ignored?\r\n--XyZ\r\n" + MP_Q + "\r\n--XyZ--"),
    ("multipart-epilogue",
     "an epilogue that is not blank makes the whole body one body_raw field",
     "--XyZ\r\n" + MP_Q + "\r\n--XyZ--\r\nignored?"),
    ("multipart-part-after-close",
     "PHP keeps reading parts after the close delimiter: the whole body is "
     "one body_raw field",
     "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\nok\r\n--XyZ--"
     "\r\n--XyZ\r\n" + MP_Q + "\r\n--XyZ--"),
    ("multipart-lf-only",
     "delimiters need CRLF; PHP, Werkzeug and Go also accept bare LF, so a "
     "delimiter after a bare LF makes the whole body one body_raw field",
     "--XyZ\nContent-Disposition: form-data; name=a\n\nv\n--XyZ--\n"),
    ("multipart-bare-lf-start",
     "a body starting with LF and a delimiter is one body_raw field",
     "\n--XyZ\r\n" + MP_Q + "\r\n--XyZ--\r\n"),
    ("multipart-junk-then-lf",
     "junk, a bare LF and a delimiter: one body_raw field",
     "junk\n--XyZ\r\n" + MP_Q + "\r\n--XyZ--"),
    ("multipart-hidden-part-lf",
     "a part hidden in file content after a bare LF, which other parsers "
     "split as a text field: the whole body is one body_raw field",
     "--XyZ\r\n" + MP_FILE + "hello\n--XyZ\r\n" + MP_Q + "\r\n--XyZ--"),
    ("multipart-hidden-part-cr",
     "a delimiter after a bare CR (Werkzeug splits lines at CR): one body_raw "
     "field",
     "--XyZ\r\n" + MP_FILE + "hello\r--XyZ\r\n" + MP_Q + "\r\n--XyZ--"),
    ("multipart-delimiter-bare-lf",
     "a delimiter line ended by a bare LF: one body_raw field",
     "--XyZ\r\n" + MP_FILE + "hello\r\n--XyZ \n" + MP_Q + "\r\n--XyZ--"),
]:
    mp_case(name, description, body, [f("body_raw", "", body)], partial=True)
X_BODY = ("--a\r\n" + MP_Q + "\r\n--a--\r\n--b\r\nContent-Disposition: "
          "form-data; name=x\r\n\r\nok\r\n--b--")
mp_case("multipart-stray-boundary",
        "boundary anywhere else in the content type is ambiguous: PHP takes "
        "the first match, here inside xboundary",
        X_BODY, [f("body_raw", "", X_BODY)], partial=True,
        content_type="multipart/form-data; xboundary=a; boundary=b")
mp_case("multipart-boundary-comma",
        "an unquoted boundary holding a comma is ambiguous: PHP ends it at the "
        "comma",
        X_BODY, [f("body_raw", "", X_BODY)], partial=True,
        content_type="multipart/form-data; boundary=a,b")
mp_case("multipart-media-type-comma",
        "multipart/form-data followed by a comma is ambiguous: PHP reads it "
        "as multipart",
        X_BODY, [f("body_raw", "", X_BODY)], partial=True,
        content_type="multipart/form-data, boundary=a")
mp_case("multipart-no-boundary",
        "multipart without a boundary is one body_raw field",
        "--XyZ\r\n\r\n", [f("body_raw", "", "--XyZ\r\n\r\n")], partial=True,
        content_type="multipart/form-data")
mp_case("multipart-unterminated",
        "a complete body without a close delimiter sets partial_parse",
        "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\nvalue",
        [mp_name("a"), f("multipart", "a", "value")], partial=True)
mp_case("multipart-truncated",
        "a truncated body without a close delimiter does not set partial_parse",
        "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\nval",
        [mp_name("a"), f("multipart", "a", "val")], body_state="truncated")
mp_case("multipart-filename-star",
        "filename* fills the filename, kept undecoded, and sets partial_parse; "
        "PHP ignores filename* and reads a text field, so the content is "
        "inspected too",
        "--XyZ\r\nContent-Disposition: form-data; name=f; "
        "filename*=UTF-8''x.php\r\n\r\n' OR 1=1--\r\n--XyZ--",
        [mp_name("f"), f("multipart_filename", "f", "UTF-8''x.php", value="' OR 1=1--"),
         f("multipart", "f", "' OR 1=1--")], partial=True)
mp_case("multipart-two-dispositions",
        "two Content-Disposition headers: the first gives name and filename, "
        "the content is inspected too, and partial_parse is set",
        "--XyZ\r\nContent-Disposition: form-data; name=q; filename=x\r\n"
        "Content-Disposition: form-data; name=q\r\n\r\n' OR 1=1--\r\n--XyZ--",
        [mp_name("q"), f("multipart_filename", "q", "x", value="' OR 1=1--"),
         f("multipart", "q", "' OR 1=1--")], partial=True)
mp_case("multipart-duplicate-names",
        "a repeated part name sets partial_parse (spec 12.1)",
        "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n"
        "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\n2\r\n--XyZ--",
        [mp_name("a"), f("multipart", "a", "1"), mp_name("a"),
         f("multipart", "a", "2")], partial=True)
mp_case("multipart-part-charset",
        "a part charset other than utf-8, us-ascii or iso-8859-1 sets "
        "partial_parse",
        "--XyZ\r\nContent-Disposition: form-data; name=a\r\n"
        "Content-Type: text/plain; charset=utf-7\r\n\r\n+ACc-\r\n--XyZ--",
        [mp_name("a"), f("multipart", "a", "+ACc-")], partial=True)
mp_case("multipart-transfer-encoding",
        "a Content-Transfer-Encoding other than 7bit, 8bit or binary sets "
        "partial_parse",
        "--XyZ\r\nContent-Disposition: form-data; name=a\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\nJyBPUiAxPTEtLQ==\r\n--XyZ--",
        [mp_name("a"), f("multipart", "a", "JyBPUiAxPTEtLQ==")], partial=True)
mp_case("multipart-boundary-lookalike",
        "--boundary followed by anything but -- or CRLF is content, and sets "
        "partial_parse",
        "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\n"
        "1\r\n--XyZz\r\n2\r\n--XyZ--",
        [mp_name("a"), f("multipart", "a", "1\r\n--XyZz\r\n2")], partial=True)
mp_case("multipart-no-name",
        "a part without a name has an empty name and sets partial_parse",
        "--XyZ\r\nContent-Type: text/plain\r\n\r\nv\r\n--XyZ--",
        [f("multipart_name", "", "", span=("body", 7, 7)), f("multipart", "", "v")],
        partial=True)
mp_case("multipart-broken-headers",
        "a part header line without a colon makes the rest one body_raw field",
        "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n"
        "--XyZ\r\nbroken line\r\n\r\n2\r\n--XyZ--",
        [mp_name("a"), f("multipart", "a", "1"),
         f("body_raw", "", "--XyZ\r\nbroken line\r\n\r\n2\r\n--XyZ--")],
        partial=True)

# --- other bodies -----------------------------------------------------------

case("body-raw-xml", "any other content type gives one body_raw field", "/",
     [PATH_ROOT, header("Content-Type", "text/xml"),
      f("body_raw", "", "<a>%27</a>", "<a>'</a>")],
     headers=[("Content-Type", "text/xml")], body="<a>%27</a>")
case("body-raw-no-content-type",
     "a body without a content type is one body_raw field", "/",
     [PATH_ROOT, f("body_raw", "", "a=1")], body="a=1")
case("body-two-content-types",
     "two Content-Type headers are ambiguous: one body_raw field and "
     "partial_parse",
     "/",
     [PATH_ROOT, JSON_H, FORM_H, f("body_raw", "", "a=1")],
     headers=[JSON, FORM], body="a=1", partial=True)
case("body-state-none", "a body is ignored while the body state is none", "/",
     [PATH_ROOT, FORM_H], headers=[FORM], body="a=1", body_state="none")
case("body-empty", "an empty body gives no field", "/", [PATH_ROOT, FORM_H],
     headers=[FORM], body="")

# --- limits -----------------------------------------------------------------
# The fields before the body take at most MAX_FIELDS - 1 slots, the last of
# them the overflow body_raw field; the body may fill up to MAX_FIELDS. A
# query or form pair needs two free slots.

n = 600
query = "&".join(f"p{i}=v" for i in range(n))
fields = [PATH_ROOT]
for i in range(n):
    if MAX_FIELDS - 2 - len(fields) < 2:
        rest = "&".join(f"p{k}=v" for k in range(i, n))
        break
    fields += [f("query_name", f"p{i}", f"p{i}"), f("query", f"p{i}", "v")]
target = "/?" + query
fields.append(f("body_raw", "", rest,
                span=("target", target.index(rest), len(target))))
assert len(fields) == 510
case("limit-query",
     "past the field limit the rest of the query is one body_raw field",
     "/?" + query, fields, partial=True)

hdrs = [(f"X-H{i}", "v") for i in range(n)]
fields = [PATH_ROOT] + [header(k, v) for k, v in hdrs[:509]]
fields.append(f("body_raw", "", "\r\n".join(f"{k}: {v}" for k, v in hdrs[509:]),
                span=("header", 509, 0, 1)))
assert len(fields) == MAX_FIELDS - 1
case("limit-headers",
     "past the field limit the remaining headers are one body_raw field of "
     "name: value lines; one slot stays free for the body",
     "/", fields, headers=hdrs, partial=True)

hdrs = [FORM] + [(f"X-H{i}", "v") for i in range(n)]
fields = [PATH_ROOT, FORM_H] + [header(f"X-H{i}", "v") for i in range(508)]
fields.append(f("body_raw", "", "\r\n".join(f"X-H{i}: v" for i in range(508, n)),
                span=("header", 509, 0, 1)))
fields.append(f("body_raw", "", "a=1&b=2"))
assert len(fields) == MAX_FIELDS
case("limit-headers-and-body",
     "when the fields before the body are full, the whole body is the last "
     "body_raw field",
     "/", fields, headers=hdrs, body="a=1&b=2", partial=True)

form = "&".join(f"f{i}=v" for i in range(n))
fields = [PATH_ROOT, FORM_H]
for i in range(n):
    if MAX_FIELDS - 1 - len(fields) < 2:
        rest = "&".join(f"f{k}=v" for k in range(i, n))
        break
    fields += [f("form_name", f"f{i}", f"f{i}"), f("form", f"f{i}", "v")]
fields.append(f("body_raw", "", rest))
assert len(fields) == MAX_FIELDS - 1
case("limit-form",
     "past the field limit the rest of a form body is one body_raw field",
     "/", fields, headers=[FORM], body=form, partial=True)

leaves = 300
body = "{" + ",".join(f'"k{i}":"v"' for i in range(leaves)) + "}"
fields = [PATH_ROOT, JSON_H]
for i in range(leaves):
    if len(fields) == MAX_FIELDS - 2:
        # The last key: its value does not fit, so it has no value span.
        fields.append(f("json_name", f"k{i}", f"k{i}"))
        rest = '"v"' + "".join(f',"k{k}":"v"' for k in range(i + 1, leaves)) + "}"
        break
    fields.append(f("json_name", f"k{i}", f"k{i}", value='"v"'))
    fields.append(f("json", f"k{i}", "v"))
fields.append(f("body_raw", "", rest))
assert len(fields) == MAX_FIELDS
case("limit-json",
     "past the field limit the rest of a JSON body, from the value that did "
     "not fit, is one body_raw field",
     "/", fields, headers=[JSON], body=body, partial=True)

parts = 600
part = "--B\r\nContent-Disposition: form-data; name=p{}\r\n\r\nv\r\n"
body = "".join(part.format(i) for i in range(parts)) + "--B--"
ct = ("Content-Type", "multipart/form-data; boundary=B")
fields = [PATH_ROOT, header(*ct)]
for i in range(parts):
    if MAX_FIELDS - 1 - len(fields) < 2:
        rest = "".join(part.format(k) for k in range(i, parts)) + "--B--"
        break
    fields += [f("multipart_name", f"p{i}", f"p{i}"), f("multipart", f"p{i}", "v")]
fields.append(f("body_raw", "", rest))
assert len(fields) == MAX_FIELDS - 1
case("limit-multipart",
     "past the field limit the rest of a multipart body, from the delimiter of "
     "the part that did not fit, is one body_raw field",
     "/", fields, headers=[ct], body=body, partial=True)

case("limit-long-names",
     "names are cut to 1024 bytes, at a character boundary when they are "
     "UTF-8, and set partial_parse; the value fields are not cut",
     "/?" + "n" * 1100 + "=1&" + "m" * 1023 + "%C3%A9=2",
     [PATH_ROOT,
      f("query_name", Rep("n", 1024), Rep("n", 1100)), f("query", Rep("n", 1024), "1"),
      f("query_name", Rep("m", 1023), "m" * 1023 + "%C3%A9", "m" * 1023 + "\u00e9"),
      f("query", Rep("m", 1023), "2")],
     partial=True)


def dump(c):
    """The case as JSON: one key per line, one header and one field per line."""
    lines = ["{"]
    for key in ("name", "description", "normaliser_version"):
        lines.append(f" {json.dumps(key)}: {json.dumps(c[key])},")
    r = c["request"]
    lines.append(' "request": {')
    for key in ("method", "target"):
        lines.append(f"  {json.dumps(key)}: {json.dumps(r[key])},")
    headers = ",\n".join("   " + json.dumps(h) for h in r["headers"])
    lines.append('  "headers": [' + ("\n" + headers + "\n  ]," if headers else "],"))
    lines.append(f'  "body": {json.dumps(r["body"])},')
    lines.append(f'  "body_state": {json.dumps(r["body_state"])}')
    lines.append(" },")
    lines.append(f' "partial_parse": {json.dumps(c["partial_parse"])},')
    fields = ",\n".join("  " + json.dumps(f) for f in c["fields"])
    lines.append(' "fields": [\n' + fields + "\n ]")
    lines.append("}")
    text = "\n".join(lines) + "\n"
    assert json.loads(text) == c
    return text


def main():
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    vectors = out / "vectors"
    vectors.mkdir(parents=True, exist_ok=True)
    for old in vectors.glob("*.json"):
        old.unlink()
    names = set()
    for c in CASES:
        assert c["name"] not in names, c["name"]
        names.add(c["name"])
        (vectors / (c["name"] + ".json")).write_text(dump(c), encoding="utf-8")
    print(f"wrote {len(CASES)} vectors to {vectors}")


if __name__ == "__main__":
    main()
