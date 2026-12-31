"""Looks for personal data in request records, independently of the scrubber that made them.

Shares no code and no patterns with scrub_openappsec.py. Its own detectors
find candidates in each raw request (as written and percent-decoded), and it counts how many of those values
survive verbatim in the scrubbed record of the same request (as written or
percent-decoded). A kind of
personal data the scrubber has no rule for shows up as survivors.

- email: an e-mail address (@ or %40);
- ipv4: a public IPv4 address that is not a version (one-digit parts, a
  .0.0 ending, or right after a product or "version");
- phone: an international number, + or %2B then 8 to 15 digits with
  optional separators;
- card: 13 to 19 digits, alone or in groups of 4, with a card network's
  prefix and length, that pass the Luhn check;
- jwt: a JSON Web Token.

User-Agent, Sec-CH-UA (browser versions) and Host (the site) are not
searched. Counts are by detector and by the part of the scrubbed request
where a survivor is (target, body, or a header's name). The report holds
counts only, never a value.

With --sample N it also writes N scrubbed requests to sign-up, login,
account, password and checkout pages that carry a query or a body (the
lowest SHA-256 of their ids) to SAMPLE as JSON lines, for a person to read.
That file holds request content: keep it on the laptop, outside the repo.

Usage (on the laptop; the raw files are untrusted data):

    python3 -I training/scripts/audit_scrubbed.py RAW_DIR SCRUBBED.jsonl.gz REPORT.json [--sample N SAMPLE.jsonl]

RAW_DIR holds the dataset's JSON files; SCRUBBED is scrub_openappsec.py's
output for them, in the same order.
"""

import argparse
import base64
import collections
import gzip
import hashlib
import ipaddress
import json
import os
import re
import urllib.parse

EMAIL = re.compile(r"[\w.+-]{1,64}(?:@|%40)[\w-]{1,63}(?:\.[\w-]{1,63})*\.[A-Za-z]{2,24}")
IPV4 = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.])")
PHONE = re.compile(r"(?:\+|%2B)(\d(?:[ .()-]|%20)?){8,15}(?!\d)")
# Not starting on the hex digits of a percent escape ("%22" then a number is the number, not 22 and it).
CARD = re.compile(r"(?<![\d%])(?<!%[0-9A-Fa-f])(?:\d{13,19}|\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?)(?!\d)")
VERSION = re.compile(r"(?i)(?:version|ver|build|chrome|chromium|brand|firefox|safari|edge|webkit|gecko|rv)\W{0,4}$")
JWT = re.compile(r"eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}")
FLOW = re.compile(r"(?i)(log-?in|sign-?(in|up)|register|account|password|checkout|profile)")
NO_IP = re.compile(r"(?i)^(user-agent|sec-ch-ua.*|host)$")


def luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def card_prefix(digits):
    """Visa, Mastercard, American Express and Discover prefixes with their lengths."""
    n = len(digits)
    return ((digits[0] == "4" and n in (13, 16, 19)) or (digits[:2] in ("34", "37") and n == 15)
            or (51 <= int(digits[:2]) <= 55 and n == 16) or (2221 <= int(digits[:4]) <= 2720 and n == 16)
            or ((digits[:4] == "6011" or digits[:2] == "65") and n in (16, 19)))


def public_ip(m):
    """A public address, not a version: versions end in .0.0, have one-digit parts, or follow a product name."""
    try:
        if not ipaddress.IPv4Address(".".join(m.groups())).is_global:
            return False
    except ValueError:
        return False
    if m.group(0).endswith(".0.0") or all(len(g) == 1 for g in m.groups()):
        return False
    return not VERSION.search(m.string[max(0, m.start() - 20):m.start()].replace("%2F", "/").replace("%3B", ";"))


def find(text):
    """{detector: [values]} of what text holds, as written and percent-decoded."""
    out = find_plain(text)
    if "%" in text:
        for det, values in find_plain(urllib.parse.unquote(text)).items():
            seen = {urllib.parse.unquote(v) for v in out.get(det, [])}
            new = [v for v in values if v not in seen]
            if new:
                out.setdefault(det, []).extend(new)
    return out


def find_plain(text):
    out = collections.defaultdict(list)
    if "@" in text or "%40" in text:
        out["email"] += EMAIL.findall(text)
    if "eyJ" in text:
        out["jwt"] += JWT.findall(text)
    if "+" in text or "%2B" in text:
        out["phone"] += [m.group(0) for m in PHONE.finditer(text)]
    for m in CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if len(set(digits)) > 1 and card_prefix(digits) and luhn(digits):
            out["card"].append(m.group(0))
    if "." in text:
        out["ipv4"] += [m.group(0) for m in IPV4.finditer(text) if public_ip(m)]
    return {k: v for k, v in out.items() if v}


def records_from(path):
    """(id, method, target, [(name, value)], body) for each request of a record file or a raw directory."""
    if os.path.isdir(path):
        for f in sorted(x for x in os.listdir(path) if x.endswith(".json")):
            with open(os.path.join(path, f), encoding="utf-8") as fh:
                for i, r in enumerate(json.load(fh)):
                    yield (f"{f[:-5]}/{i}", r["method"], r["url"], list(r["headers"].items()), r.get("data") or "")
        return
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            req = rec["request"]

            def get(d, k):
                if k in d:
                    return d[k]
                if k + "_base64" in d:
                    return base64.b64decode(d[k + "_base64"]).decode("utf-8", "replace")
                return ""

            headers = [(get(h, "name"), get(h, "value")) for h in req["headers"]]
            yield rec["id"], get(req, "method"), get(req, "target"), headers, get(req, "body")


def audit(raw, scrubbed, report, sample=0, sample_path=None):
    """Finds candidates in each raw request and counts those that survive verbatim in its scrubbed record."""
    found, survived, req_found, req_survived = (collections.Counter() for _ in range(4))
    where = collections.defaultdict(collections.Counter)
    flows = []
    n = 0
    for (rid, _m, target, headers, body), (sid, _sm, starget, sheaders, sbody) in zip(
            records_from(raw), records_from(scrubbed), strict=True):
        if not sid.endswith("/" + rid):
            raise ValueError(f"record {n}: {sid} does not match raw request {rid}")
        n += 1
        out_parts = {"target": starget, "body": sbody}
        for name, value in sheaders:
            out_parts[name.lower()] = out_parts.get(name.lower(), "") + "\n" + value
        everything = "\n".join(out_parts.values())
        if "%" in everything:
            everything += "\n" + urllib.parse.unquote(everything)
        seen, kept = set(), set()
        for part, text in [("target", target), ("body", body)] + [(name.lower(), v) for name, v in headers]:
            if NO_IP.match(part):
                continue
            for det, values in find(text).items():
                for v in values:
                    found[det] += 1
                    seen.add(det)
                    if v in everything:
                        survived[det] += 1
                        kept.add(det)
                        where[det][next((k for k, t in out_parts.items() if v in t or v in urllib.parse.unquote(t)), "?")] += 1
        for det in seen:
            req_found[det] += 1
        for det in kept:
            req_survived[det] += 1
        if sample and FLOW.search(starget.partition("?")[0]) and ("?" in starget or sbody):
            flows.append((hashlib.sha256(sid.encode()).hexdigest(), sid, _sm, starget, sheaders, sbody))
            if len(flows) > 4 * sample:
                flows = sorted(flows)[:sample]
    rep = {"raw": raw, "scrubbed": scrubbed, "requests": n,
           "detectors": {det: {"found": found[det], "requests_with": req_found[det],
                               "survived": survived[det], "requests_with_survivor": req_survived[det],
                               "survived_in": dict(where[det].most_common(12))} for det in sorted(found)}}
    if sample:
        flows = sorted(flows)[:sample]
        with open(sample_path, "w", encoding="utf-8") as out:
            for _h, sid, method, target, headers, body in flows:
                out.write(json.dumps({"id": sid, "method": method, "target": target, "headers": headers, "body": body},
                                     ensure_ascii=False) + "\n")
        rep["sample"] = len(flows)
    with open(report, "w", encoding="utf-8") as out:
        out.write(json.dumps(rep, indent=1) + "\n")
    return rep


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("raw")
    ap.add_argument("scrubbed")
    ap.add_argument("report")
    ap.add_argument("--sample", nargs=2, metavar=("N", "SAMPLE"))
    a = ap.parse_args()
    n, sp = (int(a.sample[0]), a.sample[1]) if a.sample else (0, None)
    print(json.dumps(audit(a.raw, a.scrubbed, a.report, n, sp), indent=1))


if __name__ == "__main__":
    main()
