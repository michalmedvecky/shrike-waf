"""Deduplication keys (training/data/README.md, "What the pipeline must enforce").

Two records are duplicates when their normalised fields are equal after
the values that tools and sessions fill in at random are replaced by
placeholders: case is folded, tokens of 12 or more letters, digits, `_`
and `-` that contain a digit (session ids, CSRF tokens, ULIDs, UUIDs)
become `<t>`, and every run of digits becomes `0`. Fields arrive already
decoded by the Rust normaliser. The key decides only what counts as the
same record; it is never a model input, so it cannot make serving drift.

Not yet folded: short random aliases (sqlmap's 4-letter table names) and
sleep values in words; they need the attack lab recordings to tune.
"""

import hashlib
import re

_TOKEN = re.compile(rb"(?=[a-z0-9_-]*[0-9])[a-z0-9_-]{12,}")
_DIGITS = re.compile(rb"[0-9]+")


def fold(value):
    return _DIGITS.sub(b"0", _TOKEN.sub(b"<t>", value.lower()))


def key(fields):
    """Key of a list of (kind, name, decoded) fields, as 32 hex digits."""
    h = hashlib.sha256()
    for kind, name, decoded in fields:
        h.update(kind.encode() + b"\0" + fold(name) + b"\0" + fold(decoded) + b"\1")
    return h.hexdigest()[:32]
