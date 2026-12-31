"""Scrubs open-appsec's legitimate requests dataset into common request records.

The dataset (https://github.com/openappsec/waf-comparison-project, Apache-2.0)
was recorded by browsing real websites, signing up, logging in, filling carts
and searching. Its data card says nothing about personal data, so before any
of it leaves the operator's laptop (issue #294, #296) this script replaces,
with random values of the same shape:

- cookie values (names kept);
- the credentials of Authorization and Proxy-Authorization (scheme kept);
- the values of session-, token- and key-like headers (X-CSRF-Token,
  X-Auth-Token, X-Api-Key, ...), of tracing and bot-detection headers
  (traceparent, tracestate, newrelic, X-Dtpc, X-Kpsdk-*, request and
  correlation ids) and of X-Client-Data (a browser install's variation id);
- client addresses in X-Forwarded-For, X-Real-IP, Forwarded and the like;
- e-mail addresses, JSON Web Tokens and public IPv4 addresses anywhere:
  target, body, header values, cookie names (IPv4 not in Host, Origin and
  User-Agent, where they are server addresses or browser versions);
- query, form, JSON and multipart values whose names say they hold an
  account, a contact detail, a password, a token or a per-person id (email,
  password, phone, firstName, csrf_token, uid, client_id, gclid, lat,
  cc_number, pan, acct_number, ...);
  in requests to sign-up, login and account flows also the generic ones
  (name, user, login, address, city, zip);
- every Luhn-valid run of 13 to 19 digits (alone or in groups of 4),
  whatever field it is in: card numbers, and ids or timestamps that pass
  the check by chance; the first 6 digits (the issuer prefix) stay, the
  rest is random with a new check digit, so it is still Luhn-valid;
- path segments that are tokens: after a segment such as reset, verify,
  token or users (when they hold a digit or are 16+ long), and base64url
  segments of 24+ characters with upper, lower and digits;
- the same in Referer's path and query.

"Same shape" means every letter becomes a random letter of the same case and
every digit a random digit, and a hex run with a digit stays hex; everything
else (punctuation, percent escapes, length) stays. Each run of letters and
digits maps to the same replacement throughout one run of the script (an
HMAC with a key made at start and never written), so a session keeps one
cookie across its requests and an id one value in cookie and body, but
nothing maps back. Public IPv4 addresses map to other public ones.

Sites repeat what these rules replace in places no rule covers: a session id
in a JSON body, a visitor id in a path, a login in a later URL. So a first
pass runs the same rules only to learn what they replace: the id-like runs
(8+ characters with a digit, or 20+) of every replaced value, across all
files, and the other runs (4+ characters) of personal fields and e-mail
addresses, within their own session. The second pass replaces those runs
wherever they appear (rule "echo"), except the runs of site names (Host,
Origin, Referer's host), and never in Host, Origin, User-Agent and the
Sec-CH-UA headers. When a body's length changes (JSON is re-serialised),
Content-Length follows. Header order, names, methods, paths and the rest
of each request are kept as recorded.

Usage (on the laptop; the input is untrusted data, so run isolated):

    python3 -I training/scripts/scrub_openappsec.py RAW_DIR OUT.jsonl.gz REPORT.json [JOBS]

RAW_DIR holds the dataset's JSON files (each a list of {method, url,
headers, data}). OUT gets one benign request record per request
(training/README.md, "Record formats"), source `openappsec-legitimate`,
group = the file (one browsing session), id `<source>/<file>/<index>`.
REPORT counts requests and how many each rule touched; it holds no values.
"""

import collections
import hashlib
import hmac
import ipaddress
import json
import multiprocessing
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

# Header names whose whole value is replaced (never HTTP/2 pseudo-headers such as :authority).
SECRET_HEADER = re.compile(r"(?i)(token|session|csrf|xsrf|auth|api[-_]?key|secret|signature|jwt|bearer|"
                           r"credential|password|passwd|^x-sid$|-sid$|client[-_]?id|device[-_]?id|visitor[-_]?id|"
                           r"x-amz-security|identity|^x-user|account|^x-client-data$|"
                           r"trace|dtpc|newrelic|baggage|kpsdk|correlation|request[-_]?id)")
AUTH_HEADER = re.compile(r"(?i)^(proxy-)?authorization$")
# Headers that carry a client's address: its IP addresses are replaced.
IP_HEADER = re.compile(r"(?i)^(x-forwarded-for|forwarded|x-real-ip|true-client-ip|cf-connecting-ip|x-client-ip|"
                       r"x-cluster-client-ip|client-ip|x-originating-ip|fastly-client-ip|x-envoy-external-address)$")
# Headers that name the site or the browser: only the e-mail and JWT rules apply (no IP rule: browser
# versions such as "Chrome/120.0.0.0" look like addresses), echo leaves them alone, and the runs of
# site names are never replaced by echo anywhere.
KEEP_HEADER = re.compile(r"(?i)^(host|origin|user-agent|:authority|:scheme|:method|sec-ch-ua.*)$")
# Parameter names that hold personal data, secrets or per-person ids, anywhere.
SECRET_PARAM = re.compile(r"(?i)(e-?mail|pass(word|wd)?$|passwd|pwd|phone|mobile|msisdn|tel(ephone)?$|"
                          r"first[-_ ]?name|last[-_ ]?name|full[-_ ]?name|given[-_ ]?name|family[-_ ]?name|"
                          r"sur[-_]?name|middle[-_ ]?name|birth|dob$|token|csrf|xsrf|session|^sid$|_sid$|secret|"
                          r"api[-_]?key|auth|signature|^sig$|nonce|jwt|otp|verification|ssn|card|cvv|cvc|iban|sessid|sessconf|"
                          r"cc[-_]?num|^pan$|acct[-_]?num|account[-_]?num|"
                          r"^_?uid$|user[-_]?id|client[-_]?id|^cid$|gclid|fbclid|msclkid|dclid|gbraid|wbraid|"
                          r"visitor[-_]?id|device[-_]?id|anonymous[-_]?id|^vid$|^lat$|^lng$|^lon$|latitude|longitude)")
# Generic ones, only in sign-up, login and account flows.
FLOW_PARAM = re.compile(r"(?i)^(name|user|username|user[-_]?id|login|userid|address\d?|address[-_]?line\d?|street|"
                        r"city|zip|zip[-_]?code|postal[-_]?code|postcode|state|country|company|title|gender|"
                        r"identifier|account|customer|nickname|display[-_]?name|value|answer)$")
# Replaced, but their values are categories, not people: not learned.
CATEGORY_PARAM = re.compile(r"(?i)^(state|country|title|gender|value|answer|company)$")
FLOW_URL = re.compile(r"(?i)(log-?in|log-?on|sign-?(in|up|on)|register|registration|account|auth|session|"
                      r"password|profile|customer|checkout|identity|oauth|sso|user)")
# Path segments after which the next segment is a token (password reset, e-mail verification, ...).
PATH_KEY = re.compile(r"(?i)^(reset|reset[-_]?password|verify|verification|verify[-_]?email|confirm|confirmation|"
                      r"activate|activation|token|tokens|invite|invitation|unsubscribe|magic|magic[-_]?link|"
                      r"password|passwordless|auth|session|sessions|users?|accounts?|profiles?|customers?|members?)$")
# A path segment that is a token by itself: 24+ base64url characters with upper, lower and digits.
PATH_TOKEN = re.compile(r"^(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{24,}$")
# Bounded repeats: the input holds long base64 runs, where an unbounded local part would backtrack quadratically.
# The local part may start right after a percent escape ("%22jane%40..."): escapes are not part of it, so
# a long run of them cannot push it past its bound.
EMAIL = re.compile(r"(?:(?<=%[0-9A-Fa-f]{2})|(?<![A-Za-z0-9._%+-]))[A-Za-z0-9._+-]{1,64}(@|%40|%2540)"
                   r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}")
# An international phone number in free text: + or %2B, then 8 to 15 digits with optional separators. Not
# after a letter, digit, point or %, so CSS ranges (U+0000), version builds (1.2.3+45678901) and spaces
# in queries (a+12345678) are not taken.
# Cheap test before the e-mail pattern runs. "%2540" (an escaped "%40") holds neither "@" nor "%40".
AT_SIGNS = ("@", "%40", "%2540")
PHONE = re.compile(r"(?<![\w.+%])(?:\+|%2B)\d(?:(?:[ .()-]|%20)?\d){7,14}(?!\d)")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
# Digit patterns may start right after a percent escape ("%22" then the number) but never inside one.
AFTER = r"(?:(?<=%[0-9A-Fa-f]{2})|(?<![\d%]))(?<!%[0-9A-Fa-f])"
IPV4 = re.compile(AFTER + r"(?<!\.)(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
VERSION_BEFORE = re.compile(r"(?i)(ver(sion)?|v|build|release|chrom\w*|brand|firefox|safari|edg\w*|opr|webkit|gecko|rv|os)"
                            r"[\W_]{0,4}$")
# 13 to 19 digits, alone or in groups of 4 separated by a space (also + or %20) or a dash.
CARD = re.compile(AFTER + r"(?:\d{13,19}|\d{4}(?:(?:[ +-]|%20)\d{4}){2,3}(?:(?:[ +-]|%20)\d{1,3})?)(?!\d)")
TOKEN = re.compile(r"(%[0-9A-Fa-f]{2})|([^\W_]+)")
HEX_RUN = re.compile(r"[0-9a-fA-F]*[0-9][0-9a-fA-F]*")
CACHE = 1 << 20
# Personal values shorter than this, and these words, are not learned.
PII_MIN = 4
PII_STOP = {"true", "false", "null", "none", "undefined", "http", "https", "www", "com", "html", "json", "test"}


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def ID_RUN(run):
    """A run that looks like an id rather than a word: 8+ characters with a digit."""
    return len(run) >= 8 and any(c.isdigit() for c in run)


DIGITS, LOWER, UPPER = "0123456789", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


class Scrubber:
    """Replaces personal data and secrets in dataset requests; see the module's docstring.

    With collect=True, request() only learns: every value a rule replaces adds its id-like
    runs to known and, for personal fields and e-mail addresses, its other runs of PII_MIN+
    characters to pii; the runs of site names go to public. So echo() covers exactly what
    the rules cover, wherever else it appears.
    """

    def __init__(self, key=None, known=None, collect=False, public=None):
        self.key = key or secrets.token_bytes(32)
        self.known = known if known is not None else set()  # id-like runs of secrets, all sessions
        self.public = public if public is not None else set()  # runs of site names, never replaced by echo
        self.local = set()  # personal runs of the current session
        self.pii = set()  # collected personal runs (collect mode)
        self.collect = collect
        self._cache = {}
        self.hits = collections.Counter()  # rule -> requests touched, filled by request()
        self._touched = set()

    # -- values ------------------------------------------------------------------

    def shape(self, value, pii=False):
        """A random string of value's shape.

        Each run of letters and digits is replaced on its own, keyed by the run, so the same
        id gets the same replacement wherever it appears (in a cookie, a JSON body, a path).
        Percent escapes and all other characters stay, so the value still decodes the same way.
        pii marks a personal value (a name, a login, an address) for learning in collect mode.
        """
        if not value:
            return value
        if self.collect:
            self._learn(value, pii)
        return TOKEN.sub(lambda m: m.group(1) or self._run(m.group(2)), value)

    def _learn(self, value, pii):
        for m in TOKEN.finditer(value):
            run = m.group(2)
            if not run:
                continue
            if ID_RUN(run):
                self.known.add(run)
            elif pii and len(run) >= PII_MIN and run.lower() not in PII_STOP:
                self.pii.add(run)

    def _run(self, run):
        out = self._cache.get(run)
        if out is not None:
            return out
        stream = hmac.new(self.key, run.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()
        while len(stream) < len(run):
            stream += hmac.new(self.key, stream[-32:], hashlib.sha256).digest()
        # A hex run with a digit (a hash, a UUID part) stays hex: its letters map to a-f.
        hexrun = HEX_RUN.fullmatch(run) is not None and not run.isdigit()
        lower, upper = (LOWER[:6], UPPER[:6]) if hexrun else (LOWER, UPPER)
        chars = []
        for ch, b in zip(run, stream):
            if ch.isdigit():
                chars.append(DIGITS[b % 10])
            elif ch.isupper():
                chars.append(upper[b % len(upper)])
            else:
                # Lower case and letters without case; non-ASCII letters become ASCII ones of the same case.
                chars.append(lower[b % len(lower)])
        out = "".join(chars)
        if len(self._cache) < CACHE:
            self._cache[run] = out
        return out

    def _ip(self, m, versions=True):
        s = m.group(0)
        try:
            addr = ipaddress.IPv4Address(s)
        except ValueError:
            return s
        if not addr.is_global:
            return s
        if versions and (s.endswith(".0.0") or all(len(o) == 1 for o in s.split("."))
                         or VERSION_BEFORE.search(urllib.parse.unquote(m.string[max(0, m.start() - 24):m.start()]))):
            # A version ("Chrome/126.0.0.0", "version":"4.1.0.2"), not an address.
            return s
        stream = hmac.new(self.key, b"ip" + addr.packed, hashlib.sha256).digest()
        for i in range(0, len(stream) - 3):
            new = ipaddress.IPv4Address(stream[i:i + 4])
            if new.is_global:
                return str(new)
        return "203.0.113.1"

    def _card(self, m):
        """A Luhn-valid number: the first 6 digits (the issuer prefix) stay, the rest is random, the check digit
        is recomputed, separators stay. Ids and timestamps that pass Luhn by chance are replaced too."""
        s = m.group(0)
        digits = re.sub(r"\D", "", s.replace("%20", " "))
        if len(set(digits)) == 1 or not luhn_ok(digits):
            return s
        stream = hmac.new(self.key, b"card" + digits.encode(), hashlib.sha256).digest()
        body = digits[:6] + "".join(DIGITS[b % 10] for b in stream[:len(digits) - 7])
        for check in DIGITS:
            if luhn_ok(body + check):
                break
        new = iter(body + check)
        # Only the number's digits: the 2 and 0 of a %20 separator stay.
        return re.sub(r"%20|\d", lambda m: m.group(0) if m.group(0) == "%20" else next(new), s)

    # -- ids that leak out of the places the rules cover ----------------------------

    def echo(self, value):
        """Replaces learned runs wherever they appear, except the runs of site names."""
        if not value or self.collect or not (self.known or self.local):
            return value

        def one(m):
            if m.group(1):
                return m.group(1)
            run = m.group(2)
            if (run in self.known or run in self.local) and run not in self.public:
                return self._run(run)
            return run

        new = TOKEN.sub(one, value)
        if new != value:
            self._hit("echo")
        return new

    def _email(self, m):
        s = m.group(0)
        sep = m.group(1)
        local, domain = s.split(sep, 1)
        labels = domain.split(".")
        return self.shape(local, True) + sep + ".".join([self.shape(x, True) for x in labels[:-1]] + [labels[-1]])

    def text(self, value, rule_prefix, ip=True):
        """E-mail addresses, JWTs, public IPv4 addresses, Luhn-valid numbers and phone numbers anywhere in a string."""
        new = EMAIL.sub(self._email, value) if any(a in value for a in AT_SIGNS) else value
        if new != value:
            self._hit(rule_prefix + "email")
        newer = JWT.sub(lambda m: self.shape(m.group(0)), new) if "eyJ" in new else new
        if newer != new:
            self._hit(rule_prefix + "jwt")
        if ip and "." in newer:
            newest = IPV4.sub(self._ip, newer)
            if newest != newer:
                self._hit(rule_prefix + "ip")
            newer = newest
        newest = CARD.sub(self._card, newer)
        if newest != newer:
            self._hit(rule_prefix + "card")
        newer = newest
        if "+" in newer or "%2B" in newer:
            newest = PHONE.sub(lambda m: re.sub(r"\d+", lambda d: self.shape(d.group(0)), m.group(0)), newer)
            if newest != newer:
                self._hit(rule_prefix + "phone")
            newer = newest
        return newer

    def _hit(self, rule):
        self._touched.add(rule)

    # -- parts of a request --------------------------------------------------------

    def _param(self, name, flow):
        return bool(SECRET_PARAM.search(name)) or (flow and bool(FLOW_PARAM.match(name)))

    def _value(self, name, value):
        return self.shape(value, not CATEGORY_PARAM.match(name))

    def query(self, qs, flow, rule):
        """An application/x-www-form-urlencoded string, its pairs kept in order and form."""
        if not qs:
            return qs
        out = []
        for pair in qs.split("&"):
            name, eq, value = pair.partition("=")
            dname = urllib.parse.unquote_plus(name)
            if eq and value and self._param(dname, flow):
                out.append(name + "=" + self._value(dname, value))
                self._hit(rule)
            else:
                out.append(pair)
        return "&".join(out)

    def path(self, path):
        """Tokens in path segments: after a segment such as reset, verify or users, or long base64url ones."""
        segs = path.split("/")
        out = []
        for i, seg in enumerate(segs):
            prev = urllib.parse.unquote(segs[i - 1]) if i else ""
            if seg and (PATH_TOKEN.match(seg) or (PATH_KEY.match(prev) and any(c.isdigit() for c in seg))
                        or (PATH_KEY.match(prev) and len(seg) >= 16)):
                out.append(self.shape(seg, True))
                self._hit("path_token")
            else:
                out.append(seg)
        return "/".join(out)

    def json_value(self, v, flow, sensitive=False, name=""):
        if isinstance(v, dict):
            return {k: self.json_value(x, flow, sensitive or self._param(str(k), flow), str(k) if not sensitive else name)
                    for k, x in v.items()}
        if isinstance(v, list):
            return [self.json_value(x, flow, sensitive, name) for x in v]
        if sensitive and isinstance(v, str) and v:
            self._hit("json")
            return self._value(name, v)
        if isinstance(v, str) and v[:1] in "{[":
            # JSON sent as a string inside JSON: its fields get the same rules.
            try:
                inner = json.loads(v)
            except ValueError:
                return v
            new = self.json_value(inner, flow)
            if new != inner:
                self._hit("json_nested")
                return json.dumps(new, ensure_ascii=False, separators=(",", ":"))
            return v
        if sensitive and isinstance(v, int) and not isinstance(v, bool):
            # Phone numbers and ids sent as numbers: the same count of digits.
            self._hit("json")
            digits = self.shape(str(abs(v)))
            if len(digits) > 1 and digits[0] == "0":
                digits = str(int(digits[0]) + 1 + v % 8) + digits[1:]
            return (-1 if v < 0 else 1) * int(digits)
        if sensitive and isinstance(v, float):
            # Coordinates: the digits change, the sign, point and exponent stay.
            self._hit("json")
            return float(re.sub(r"\d+", lambda m: self.shape(m.group(0)), repr(v)))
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
            # Browsers send JSON.stringify output, which this reproduces; anything else is counted.
            if json.dumps(doc, ensure_ascii=False, separators=(",", ":")) != data:
                self._hit("json_reformatted")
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
                    out.append(head + sep + self._value(nm.group(1), core) + tail)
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
                if any(a in n for a in AT_SIGNS):
                    n = self.text(n, "cookie_name_")
                pairs.append(n + eq + self.shape(v) if eq else pair)
            self._hit("cookie")
            return ";".join(pairs)
        if AUTH_HEADER.match(name):
            scheme, sp, cred = value.partition(" ")
            self._hit("authorization")
            return scheme + sp + self.shape(cred) if sp else self.shape(value)
        if IP_HEADER.match(name):
            self._hit("ip_header")
            # IPv4 addresses mapped to other public ones; IPv6 and obfuscated ids replaced by shape.
            v = IPV4.sub(lambda m: self._ip(m, versions=False), value)
            return re.sub(r"[0-9A-Fa-f]*:[0-9A-Fa-f:]+|_[A-Za-z0-9_-]+", lambda m: self.shape(m.group(0)), v)
        if not name.startswith(":") and SECRET_HEADER.search(name):
            self._hit("session_header")
            return self.shape(value)
        if KEEP_HEADER.match(name):
            if self.collect and low in ("host", ":authority", "origin"):
                self.public.update(m.group(2) for m in TOKEN.finditer(value) if m.group(2))
            # Site names and server addresses are not personal; browser versions look like IPs.
            return self.text(value, "header_", ip=False)
        if low == "referer":
            page, q, qs = value.partition("?")
            if self.collect:
                host = urllib.parse.urlsplit(page).hostname or ""
                self.public.update(m.group(2) for m in TOKEN.finditer(host) if m.group(2))
            # A page address: its path and query are scrubbed as a request's would be.
            scheme, sep, rest = page.partition("://")
            if sep:
                hostpart, slash, p = rest.partition("/")
                page = scheme + sep + hostpart + slash + self.path(p)
            if q:
                value = page + q + self.query(qs, bool(FLOW_URL.search(page)), "referer_query")
            else:
                value = page
        return self.text(value, "header_")

    def request(self, r):
        """(method, target, headers, body) of one dataset request, scrubbed."""
        self._touched = set()
        method, url, headers, data = r["method"], r["url"], r["headers"], r.get("data") or ""
        path, q, qs = url.partition("?")
        flow = bool(FLOW_URL.search(path))
        ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        target = self.echo(self.text(self.path(path), "target_") + q + self.text(self.query(qs, flow, "query"), "target_"))
        body = self.echo(self.text(self.body(data, ctype, flow), "body_"))
        delta = len(body.encode("utf-8", "surrogatepass")) - len(data.encode("utf-8", "surrogatepass"))
        new_headers = []
        for k, v in headers.items():
            nv = self.header(k, v)
            if not KEEP_HEADER.match(k):
                nv = self.echo(nv)
            elif nv != v:
                self._hit("kept_header_changed")
            if delta and k.lower() == "content-length" and v.strip().isdigit():
                # The body's length changed (re-serialised JSON): the header follows it.
                nv = str(int(v) + delta)
                self._hit("content_length")
            new_headers.append((k, nv))
        for rule in self._touched:
            self.hits[rule] += 1
        if self._touched:
            self.hits["any"] += 1
        return method, target, new_headers, body


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _learn_file(path):
    """The id-like runs of a file's secrets and the runs of its site names."""
    sc = Scrubber(b"\0" * 32, collect=True)
    for r in _load(path):
        sc.request(r)
    return sc.known, sc.public


_worker = None


def _init(key, known, public):
    global _worker
    _worker = Scrubber(key, known, public=public)


def _scrub_file(path):
    """The records of one file and the rule counts of its requests."""
    reqs = _load(path)
    # Personal values (names, logins, addresses) are learned per session only.
    learner = Scrubber(_worker.key, collect=True)
    for r in reqs:
        learner.request(r)
    _worker.local = learner.pii - _worker.public
    _worker.hits = collections.Counter()
    group = os.path.basename(path)[: -len(".json")]
    recs = []
    for i, r in enumerate(reqs):
        method, target, headers, body = _worker.request(r)
        b = body.encode("utf-8", "surrogatepass")
        recs.append(records.request_record(
            id=f"{SOURCE}/{group}/{i}", source=SOURCE, licence=LICENCE, label="benign", group=group,
            method=method.encode(), target=target.encode("utf-8", "surrogatepass"),
            headers=[(k.encode("utf-8", "surrogatepass"), v.encode("utf-8", "surrogatepass")) for k, v in headers],
            body=b, body_state="complete" if b else "none"))
    return recs, _worker.hits


def run(raw, out, report_path, jobs=4):
    """Two passes over the files: learn the id-like runs of every file's secrets (an id can
    recur in another session of the same site), then scrub. jobs worker processes share one key."""
    files = [os.path.join(raw, f) for f in sorted(os.listdir(raw)) if f.endswith(".json")]
    key = secrets.token_bytes(32)
    known, public = set(), set()
    hits = collections.Counter()
    n = 0

    def gen(results):
        nonlocal n
        for recs, h in results:
            hits.update(h)
            n += len(recs)
            yield from recs

    if jobs <= 1:
        for f in files:
            k, p = _learn_file(f)
            known |= k
            public |= p
        _init(key, known, public)
        written = records.write_jsonl_gz(pathlib.Path(out), gen(map(_scrub_file, files)))
    else:
        with multiprocessing.Pool(jobs) as pool:
            for k, p in pool.imap(_learn_file, files):
                known |= k
                public |= p
        with multiprocessing.Pool(jobs, initializer=_init, initargs=(key, known, public)) as pool:
            written = records.write_jsonl_gz(pathlib.Path(out), gen(pool.imap(_scrub_file, files)))
    rep = {"files": len(files), "requests": n, "written": written, "known_id_runs": len(known),
           "public_runs": len(public),
           "touched": {k: {"requests": v, "share": round(v / n, 6) if n else 0.0} for k, v in sorted(hits.items())}}
    pathlib.Path(report_path).write_text(json.dumps(rep, indent=1) + "\n", encoding="utf-8")
    return rep


if __name__ == "__main__":
    if len(sys.argv) not in (4, 5):
        sys.exit(__doc__.split("Usage", 1)[1].split("\n\n")[1])
    print(json.dumps(run(*sys.argv[1:4], *[int(x) for x in sys.argv[4:]]), indent=1))
