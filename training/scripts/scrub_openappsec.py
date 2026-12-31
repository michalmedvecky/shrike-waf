"""Scrubs open-appsec's legitimate requests dataset into common request records.

The dataset (https://github.com/openappsec/waf-comparison-project, Apache-2.0)
was recorded by browsing real websites, signing up, logging in, filling carts
and searching. Its data card says nothing about personal data, so before any
of it leaves the operator's laptop (issue #294, #296) this script replaces,
with random values of the same shape:

- cookie values (names kept);
- the credentials of Authorization and Proxy-Authorization (scheme kept);
- the values of session-, token- and key-like headers (X-CSRF-Token,
  X-Auth-Token, X-Api-Key, ...) and of X-Client-Data (a browser install's
  variation id);
- e-mail addresses and JSON Web Tokens anywhere: target, body, header values;
- query, form, JSON and multipart values whose names say they hold an
  account, a contact detail, a password or a token (email, password, phone,
  firstName, csrf_token, ...); in requests to sign-up, login and account
  flows also the generic ones (name, user, login, address, city, zip).

"Same shape" means every letter becomes a random letter of the same case and
every digit a random digit; everything else (punctuation, separators,
length) stays. A value maps to the same replacement throughout one run (an
HMAC with a key made at start and never written), so a session keeps one
cookie across its requests, but nothing maps back. Header order, names,
methods, paths and the rest of each request are kept as recorded.

Usage (on the laptop; the input is untrusted data, so run isolated):

    python3 -I training/scripts/scrub_openappsec.py RAW_DIR OUT.jsonl.gz REPORT.json

RAW_DIR holds the dataset's JSON files (each a list of {method, url,
headers, data}). OUT gets one benign request record per request
(training/README.md, "Record formats"), source `openappsec-legitimate`,
group = the file (one browsing session), id `<source>/<file>/<index>`.
REPORT counts requests and how many each rule touched; it holds no values.
"""

import collections
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import sys
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from shrike_training import records  # noqa: E402

SOURCE = "openappsec-legitimate"
LICENCE = "Apache-2.0"

# Header names whose whole value is replaced.
SECRET_HEADER = re.compile(r"(?i)(token|session|csrf|xsrf|auth|api[-_]?key|secret|signature|jwt|bearer|"
                           r"credential|password|passwd|^x-sid$|-sid$|client[-_]?id|device[-_]?id|visitor[-_]?id|"
                           r"x-amz-security|identity|^x-user|account|^x-client-data$)")
AUTH_HEADER = re.compile(r"(?i)^(proxy-)?authorization$")
# Parameter names that hold personal data or secrets, anywhere.
SECRET_PARAM = re.compile(r"(?i)(e-?mail|pass(word|wd)?$|passwd|pwd|phone|mobile|msisdn|tel(ephone)?$|"
                          r"first[-_ ]?name|last[-_ ]?name|full[-_ ]?name|given[-_ ]?name|family[-_ ]?name|"
                          r"sur[-_]?name|middle[-_ ]?name|birth|dob$|token|csrf|xsrf|session|^sid$|_sid$|secret|"
                          r"api[-_]?key|auth|signature|^sig$|nonce|jwt|otp|verification|ssn|card|cvv|cvc|iban)")
# Generic ones, only in sign-up, login and account flows.
FLOW_PARAM = re.compile(r"(?i)^(name|user|username|user[-_]?id|login|userid|address\d?|address[-_]?line\d?|street|"
                        r"city|zip|zip[-_]?code|postal[-_]?code|postcode|state|country|company|title|gender|"
                        r"identifier|account|customer|nickname|display[-_]?name|value|answer)$")
FLOW_URL = re.compile(r"(?i)(log-?in|log-?on|sign-?(in|up|on)|register|registration|account|auth|session|"
                      r"password|profile|customer|checkout|identity|oauth|sso|user)")
# Bounded repeats: the input holds long base64 runs, where an unbounded local part would backtrack quadratically.
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}(@|%40|%2540)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
HEX = re.compile(r"[0-9A-Fa-f]{2}")
DIGITS, LOWER, UPPER = "0123456789", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


class Scrubber:
    def __init__(self, key=None):
        self.key = key or secrets.token_bytes(32)
        self.hits = collections.Counter()  # rule -> requests touched, filled by request()
        self._touched = set()

    # -- values ------------------------------------------------------------------

    def shape(self, value):
        """A random string of value's shape, the same for the same value in this run."""
        if not value:
            return value
        stream = hmac.new(self.key, value.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()
        out, i, j = [], 0, 0
        while j < len(value):
            ch = value[j]
            j += 1
            if ch == "%" and HEX.fullmatch(value[j:j + 2]):
                # A percent escape stays as it is, so the value still decodes the same way.
                out.append(value[j - 1:j + 2])
                j += 2
                continue
            if i + 1 >= len(stream):
                stream += hmac.new(self.key, stream, hashlib.sha256).digest()
            b = stream[i]
            i += 1
            if ch.isdigit() and ch.isascii():
                out.append(DIGITS[b % 10])
            elif ch.isascii() and ch.islower():
                out.append(LOWER[b % 26])
            elif ch.isascii() and ch.isupper():
                out.append(UPPER[b % 26])
            elif ch.isalpha():
                # Non-ASCII letters: an ASCII letter of the same case keeps the shape without the text.
                out.append((UPPER if ch.isupper() else LOWER)[b % 26])
            else:
                out.append(ch)
        return "".join(out)

    def _email(self, m):
        s = m.group(0)
        sep = m.group(1)
        local, domain = s.split(sep, 1)
        labels = domain.split(".")
        return self.shape(local) + sep + ".".join([self.shape(x) for x in labels[:-1]] + [labels[-1]])

    def text(self, value, rule_prefix):
        """E-mail addresses and JWTs anywhere in a string."""
        new = EMAIL.sub(self._email, value) if ("@" in value or "%40" in value) else value
        if new != value:
            self._hit(rule_prefix + "email")
        newer = JWT.sub(lambda m: self.shape(m.group(0)), new) if "eyJ" in new else new
        if newer != new:
            self._hit(rule_prefix + "jwt")
        return newer

    def _hit(self, rule):
        self._touched.add(rule)

    # -- parts of a request --------------------------------------------------------

    def _param(self, name, flow):
        return bool(SECRET_PARAM.search(name)) or (flow and bool(FLOW_PARAM.match(name)))

    def query(self, qs, flow, rule):
        """An application/x-www-form-urlencoded string, its pairs kept in order and form."""
        if not qs:
            return qs
        out = []
        for pair in qs.split("&"):
            name, eq, value = pair.partition("=")
            dname = urllib.parse.unquote_plus(name)
            if eq and value and self._param(dname, flow):
                out.append(name + "=" + self.shape(value))
                self._hit(rule)
            else:
                out.append(pair)
        return "&".join(out)

    def json_value(self, v, flow, sensitive=False):
        if isinstance(v, dict):
            return {k: self.json_value(x, flow, sensitive or self._param(str(k), flow)) for k, x in v.items()}
        if isinstance(v, list):
            return [self.json_value(x, flow, sensitive) for x in v]
        if sensitive and isinstance(v, str) and v:
            self._hit("json")
            return self.shape(v)
        if sensitive and isinstance(v, int) and not isinstance(v, bool):
            # Phone numbers and ids sent as numbers: the same count of digits.
            self._hit("json")
            digits = self.shape(str(abs(v)))
            if len(digits) > 1 and digits[0] == "0":
                digits = str(int(digits[0]) + 1 + v % 8) + digits[1:]
            return (-1 if v < 0 else 1) * int(digits)
        return v

    def body(self, data, ctype, flow):
        if not data:
            return data
        c = ctype.split(";")[0].strip().lower()
        if c == "application/x-www-form-urlencoded" or (not c and "=" in data and "{" not in data[:1]):
            return self.query(data, flow, "form")
        if c.endswith("json") or data[:1] in "{[":
            try:
                doc = json.loads(data)
            except ValueError:
                return data
            new = self.json_value(doc, flow)
            if new == doc:
                return data
            return json.dumps(new, ensure_ascii=False, separators=(",", ":"))
        if c.startswith("multipart/form-data"):
            m = re.search(r'boundary="?([^";]+)"?', ctype)
            if not m:
                return data
            parts = data.split("--" + m.group(1))
            out = []
            for p in parts:
                head, sep, value = p.partition("\r\n\r\n")
                nm = re.search(r'name="([^"]*)"', head)
                if sep and nm and "filename=" not in head and self._param(nm.group(1), flow):
                    tail = "\r\n" if value.endswith("\r\n") else ""
                    core = value[: len(value) - len(tail)]
                    out.append(head + sep + self.shape(core) + tail)
                    self._hit("multipart")
                else:
                    out.append(p)
            return ("--" + m.group(1)).join(out)
        return data

    def header(self, name, value):
        low = name.lower()
        if low == "cookie":
            pairs = []
            for pair in value.split(";"):
                n, eq, v = pair.partition("=")
                pairs.append(n + eq + self.shape(v) if eq else pair)
            self._hit("cookie")
            return ";".join(pairs)
        if AUTH_HEADER.match(name):
            scheme, sp, cred = value.partition(" ")
            self._hit("authorization")
            return scheme + sp + self.shape(cred) if sp else self.shape(value)
        if SECRET_HEADER.search(name):
            self._hit("session_header")
            return self.shape(value)
        if low in ("referer", "origin") and "?" in value:
            # A page address: its query is scrubbed as a request's would be.
            page, q, qs = value.partition("?")
            value = page + q + self.query(qs, bool(FLOW_URL.search(page)), "referer_query")
        return self.text(value, "header_")

    def request(self, r):
        """(method, target, headers, body) of one dataset request, scrubbed."""
        self._touched = set()
        method, url, headers, data = r["method"], r["url"], r["headers"], r.get("data") or ""
        path, q, qs = url.partition("?")
        flow = bool(FLOW_URL.search(path))
        ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        target = self.text(path, "target_") + q + self.text(self.query(qs, flow, "query"), "target_")
        new_headers = [(k, self.header(k, v)) for k, v in headers.items()]
        body = self.text(self.body(data, ctype, flow), "body_")
        for rule in self._touched:
            self.hits[rule] += 1
        if self._touched:
            self.hits["any"] += 1
        return method, target, new_headers, body


def run(raw, out, report_path):
    sc = Scrubber()
    files = sorted(f for f in os.listdir(raw) if f.endswith(".json"))
    counts = collections.Counter()

    def gen():
        for f in files:
            with open(os.path.join(raw, f), encoding="utf-8") as fh:
                reqs = json.load(fh)
            group = f[: -len(".json")]
            for i, r in enumerate(reqs):
                counts["requests"] += 1
                method, target, headers, body = sc.request(r)
                b = body.encode("utf-8", "surrogatepass")
                yield records.request_record(
                    id=f"{SOURCE}/{group}/{i}", source=SOURCE, licence=LICENCE, label="benign", group=group,
                    method=method.encode(), target=target.encode("utf-8", "surrogatepass"),
                    headers=[(k.encode("utf-8", "surrogatepass"), v.encode("utf-8", "surrogatepass")) for k, v in headers],
                    body=b, body_state="complete" if b else "none")

    written = records.write_jsonl_gz(pathlib.Path(out), gen())
    n = counts["requests"]
    rep = {"files": len(files), "requests": n, "written": written,
           "touched": {k: {"requests": v, "share": round(v / n, 6) if n else 0.0} for k, v in sorted(sc.hits.items())}}
    pathlib.Path(report_path).write_text(json.dumps(rep, indent=1) + "\n", encoding="utf-8")
    return rep


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__.split("Usage", 1)[1].split("\n\n")[1])
    print(json.dumps(run(*sys.argv[1:]), indent=1))
