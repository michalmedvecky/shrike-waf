"""A test-only stand-in for the bundle format 2 bindings of shrike_core, until team 1's module has them.

The pipeline never implements the name slot or the format 2 layout itself
(spec 10.1): it calls `shrike_core.name_slot` and `shrike_core.tokens(...,
name=, format=2)`. Until the module has them, the tests add them to the
real module here, built from its format 1 `tokens` and the design note's
name table (dev-docs/ml/field-aware-input.md), and remove them afterwards.
An attribute the module already has is never replaced, so once the real
bindings exist the same tests run against them unchanged.

`spans_of` stands in for `shrike_core.spans` in the renaming tests only: it
finds the raw bytes of name fields in small, hand-written requests. It is
not a parser and only works for the requests of those tests.
"""

import shrike_core

SLOT = 32
SEPARATOR = 273
NAMED = ("query", "form", "cookie", "multipart", "multipart_filename", "json")


def name_slot(kind, name):
    """The 32 slot bytes of the design note's name table: the name, lowercased for a header, last 32 bytes."""
    if not isinstance(name, bytes):
        raise TypeError("name must be bytes")
    if kind == "header":
        name = bytes(b + 32 if 65 <= b <= 90 else b for b in name)
    elif kind not in NAMED:
        name = b""
    return name[-SLOT:]


class Patch:
    """Adds the format 2 names to the real module (only the missing ones); undo() removes them."""

    def __init__(self):
        self.added = []
        self.original_tokens = None

    def apply(self):
        core = shrike_core
        consts = {"SEQUENCE_LENGTH_V2": 290, "VOCABULARY_SIZE_V2": 274, "SEPARATOR_TOKEN": SEPARATOR,
                  "NAME_SLOT": SLOT, "BUNDLE_FORMATS": (1, 2), "name_slot": name_slot}
        for k, v in consts.items():
            if not hasattr(core, k):
                setattr(core, k, v)
                self.added.append(k)
        try:
            core.tokens("query", b"x", core.PREFILTER_VERSION, name=b"", format=1)
        except TypeError:
            original = core.tokens
            self.original_tokens = original

            def tokens(kind, value, prefilter_version=core.PREFILTER_VERSION, name=b"", format=1):
                if format == 1:
                    return original(kind, value, prefilter_version)
                if format != 2:
                    raise ValueError(f"unknown format {format}")
                slot = name_slot(kind, name)
                head = [core.PADDING_TOKEN] * (SLOT - len(slot)) + list(slot) + [SEPARATOR]
                return [[s[0]] + head + list(s[1:]) for s in original(kind, value, prefilter_version)]

            core.tokens = tokens
        return self

    def undo(self):
        for k in self.added:
            delattr(shrike_core, k)
        if self.original_tokens is not None:
            shrike_core.tokens = self.original_tokens


def spans_of(method, target, headers, body=b"", body_state="none"):
    """Spans of the name fields of a small test request: (source, None, start, end, None, None) per field.

    Value fields get (source, None, 0, 0, None, None): the renaming rule reads only name fields' spans."""
    fields, _partial = shrike_core.normalise(method, target, headers, body, body_state)
    cursor = {"target": target.find(b"?") + 1, "body": 0}
    out = []
    for kind, _name, raw, _decoded in fields:
        if kind == "query_name":
            start = target.index(raw, cursor["target"])
            cursor["target"] = start + len(raw)
            out.append(("target", None, start, start + len(raw), None, None))
        elif kind in ("form_name", "json_name", "multipart_name"):
            lead = {"form_name": b"", "json_name": b'"', "multipart_name": b'name="'}[kind]
            start = body.index(lead + raw, cursor["body"]) + len(lead)
            cursor["body"] = start + len(raw)
            out.append(("body", None, start, start + len(raw), None, None))
        else:
            out.append(("header" if kind in ("header", "cookie", "cookie_name") else "target", None, 0, 0, None, None))
    return out


class FakeCore:
    """normalise from the real module, spans from spans_of: the `core` argument of renaming.rename."""

    normalise = staticmethod(shrike_core.normalise)
    spans = staticmethod(spans_of)
