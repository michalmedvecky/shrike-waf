"""Benign canaries: fixed benign values that `evaluate` scores in every run (issue #125).

Model 0.3.0 blocked the Nextcloud form value `America/Mexico_City` in all
402 test requests that carried it. Through the engine at its medium
thresholds it blocks 67 of the 483 time zone names of the tz database in
at least one place (150 of the 1,449 canary requests), because nikto's
discovery probes
(`/8ZoqTpgg.tcl`, `/Web_Store/web_store.cgi`) trained it to read
slash-separated mixed-case identifiers as attacks. No gate measured it:
the benign test set held one of those names. The canaries make such a
regression visible in every evaluation report, whatever the test set
holds.

Each time zone name with a slash (`canary-timezones.txt`, the IANA tz
database, public domain) is placed into three ordinary requests: a form
field and a query parameter `timezone`, and a JSON body
`{"timezone": ...}`. `evaluate` replays them through the engine at the
medium thresholds and reports how many are blocked and detected and which
values are blocked (`sets.benign_canaries`, report.md, and a known
weakness when any is blocked). A report, not a gate: spec 11.3 has no
such gate, and the canaries are far too few to measure a rate.

The engine scores the whole request, so each place also has a baseline:
the same request with the value `UTC`, which the prefilter clears. When
the baseline itself is blocked or detected (0.3.0 blocks the path
`/settings`), the canaries of that place say nothing about the value and
are reported as not measured, never as passing.

The canaries are never training data. The `identifiers` family is built
for the same shape (`Area/Place` with invented places), so a canary score
of 0 shows that invented places transfer to real ones, not that every
slash-separated identifier is solved. The hard-negative family
`identifiers` (hardneg.py) generates zone-style names with invented
places, and a test checks that none is a canary.
"""

import json
import pathlib
import urllib.parse

from .replay import as_request

TIMEZONES_FILE = pathlib.Path(__file__).with_name("canary-timezones.txt")
PLACES = ("form", "query", "json")
BASELINE = "UTC"
PATH = b"/api/settings"
HOST = b"canary.example.org"


def timezones():
    """The canary time zone names, in file order."""
    lines = TIMEZONES_FILE.read_text(encoding="utf-8").splitlines()
    return [x.strip() for x in lines if x.strip() and not x.startswith("#")]


def request(value, place, name="timezone"):
    """One ordinary request (C2 shape, as `replay` sends it) carrying `value` as parameter `name`, in one place."""
    headers = [(b"Host", HOST), (b"User-Agent", b"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 "
                                                b"Firefox/128.0")]
    if place == "query":
        target = PATH + b"?" + urllib.parse.urlencode({name: value}).encode()
        return as_request(b"GET", target, headers, b"", "none")
    if place == "form":
        body, ctype = urllib.parse.urlencode({name: value}).encode(), b"application/x-www-form-urlencoded"
    elif place == "json":
        body, ctype = json.dumps({name: value}).encode(), b"application/json"
    else:
        raise ValueError(f"unknown canary place {place!r}")
    headers += [(b"Content-Type", ctype), (b"Content-Length", str(len(body)).encode())]
    return as_request(b"POST", PATH, headers, body, "complete")


def requests():
    """[(value, place, request)] for every canary value and place."""
    return [(v, p, request(v, p)) for v in timezones() for p in PLACES]


def baselines():
    """[(place, request)]: each place with the value `UTC`, which the prefilter clears."""
    return [(p, request(BASELINE, p)) for p in PLACES]
