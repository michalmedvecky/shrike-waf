"""Which field of a recorded attack request holds the attack (issue #218).

A recorded request (attack lab) carries no note of where its payload is, so
two gates of spec 11.3 had no data: detection on the evasion subset, which
transforms payloads, and the share of attack fields the prefilter clears.
The driver gives every injection tool one start request on the held-out
target (labs/attack/driver/drive.py). A value that differs from that
request is what the tool put there.

`find` names a field only when exactly one value differs. It returns no
field when nothing differs, when several do (a crawled form, nuclei's
templates that fill every parameter), on another path (a crawl) and for the tools without a start
request of their own (`nuclei-tags`, nikto and ZAP, which choose their own
paths). The rule reads the request only, never a window or a score, so it
cannot favour fields the prefilter or the model handles well.

A named field need not hold an attack: the tools also send neutral values
(XSStrike's crawl, dalfox's markers). `payload` says whether it does, by
the rules of labels.py.

This is evaluation data only. The test records are not changed; augment
and evaluate call this module when they read them.
"""

import re

from . import labels, records

_SQLI = {b"page": b"user-info.php", b"username": b"bob", b"password": b"x",
         b"user-info-php-submit-button": b"View Account Details"}
_DNS = {b"page": b"dns-lookup.php", b"target_host": b"example.org", b"dns-lookup-php-submit-button": b"Lookup DNS"}
_FILE = {b"page": b"text-file-viewer.php", b"textfile": b"http://www.textfiles.com/hacking/auditool.txt",
         b"text-file-viewer-php-submit-button": b"View File"}
# The start requests on the held-out target per tool, as parameter -> value in query and form; a test compares them
# with the driver.
START = {"sqlmap": (_SQLI,), "ghauri": (_SQLI,), "commix": (_DNS,), "dalfox": (_DNS,), "xsstrike": (_DNS,),
         "nuclei": (_SQLI, _DNS, _FILE)}
START_PATH = b"/index.php"
VALUE_KINDS = frozenset({"query", "form", "json", "cookie", "multipart", "body_raw"})
# Cookies the application sets itself (PHP's session id, Mutillidae's hint level), as it sets them.
APP_COOKIES = {b"PHPSESSID": re.compile(rb"[0-9a-z]{26,32}"), b"showhints": re.compile(rb"[0-9]")}
NO_FIELD = ("no start request", "another path", "nothing differs", "several differ")


def _name(f):
    return records.get_bytes(f, "name") if "name" in f or "name_base64" in f else b""


def _ordinary(f, start, page):
    """Whether a value field is as the tool's start request (or the application) has it."""
    name, value = _name(f), records.get_bytes(f, "decoded")
    if f["kind"] == "cookie":
        rule = APP_COOKIES.get(name)
        return bool(rule and rule.fullmatch(value))
    if page == b"login.php" and name in (b"page", b"redirectPage"):
        # Mutillidae redirects a visitor to its login page and names the page it came from: the tool followed.
        return value == (b"login.php" if name == b"page" else start[b"page"])
    return start.get(name) == value


def find(rec, tool):
    """(index, None) of the one field the tool changed, or (None, why) with why one of NO_FIELD."""
    starts = START.get(tool)
    fields = rec["fields"]
    path = next((records.get_bytes(f, "decoded") for f in fields if f["kind"] == "path"), b"")
    if starts is None:
        return None, "no start request"
    if path != START_PATH:
        return None, "another path"
    page = next((records.get_bytes(f, "decoded") for f in fields if f["kind"] == "query" and _name(f) == b"page"), None)
    best = None
    for start in starts:
        changed = [i for i, f in enumerate(fields) if f["kind"] in VALUE_KINDS and not _ordinary(f, start, page)]
        if best is None or len(changed) < len(best):
            best = changed
    if not best:
        # The start request itself, or one changed in a header: the one header that carries a payload, if any.
        best = [i for i, f in enumerate(fields) if f["kind"] == "header" and labels.payload(f)
                and not _lab_url(records.get_bytes(f, "decoded"))]
    if len(best) == 1:
        return best[0], None
    return None, "several differ" if best else "nothing differs"


def _lab_url(value):
    return bool(re.match(rb"https?://[^/]*\.lab\.test(?:[:/?#]|$)", value, re.I))


def payload(rec, index):
    """Whether the named field carries a payload (labels.payload), not a neutral value."""
    f = rec["fields"][index]
    name = _name(f) if f["kind"] in ("query", "form", "json", "multipart") else None
    return labels.payload(f, name)


def attack_field(rec, tool):
    """(index, None) of the field that holds the attack of a recorded attack request, or (None, why).

    why is one of NO_FIELD, `neutral value`, or a reason of labels.evaluation_label: a request that is not scored
    as an attack has no attack field.
    """
    label, reason = labels.evaluation_label(rec, tool)
    if reason or label != rec["label"]:
        return None, reason or "another class"
    index, why = find(rec, tool)
    if index is None:
        return None, why
    return (index, None) if payload(rec, index) else (None, "neutral value")
