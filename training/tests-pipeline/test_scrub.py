"""training/scripts/scrub_openappsec.py: what it replaces, what it keeps, and the record files it writes.

Every value below is made up for the test.
"""

import gzip
import importlib.util
import json
import pathlib
import re
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
# Imported by name, so the worker processes of run(jobs > 1) can import it too.
sys.path.insert(0, str(HERE.parent / "scripts"))
import scrub_openappsec as scrub  # noqa: E402

KEY = b"k" * 32


def same_shape(a, b):
    """Letters stay letters of the same case, digits stay digits, the rest is equal."""
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x.isdigit() != y.isdigit() or (x.isalpha() and (not y.isalpha() or x.isupper() != y.isupper())):
            return False
        if not x.isalnum() and x != y:
            return False
    return True


class Shape(unittest.TestCase):
    def test_shape_keeps_classes_length_and_escapes(self):
        sc = scrub.Scrubber(KEY)
        for v in ("Abc-123_xyz", "9ccc81a051d086e47959690dd5c1a34d", "a.b+c@d", "x" * 200):
            out = sc.shape(v)
            self.assertTrue(same_shape(v, out), (v, out))
            self.assertNotEqual(v, out)
        self.assertEqual(sc.shape("a%40b%2Fc")[1:4], "%40")
        self.assertEqual(sc.shape("a%40b%2Fc")[5:8], "%2F")
        self.assertRegex(sc.shape("Žluťoučký"), r"^[A-Z][a-z]{8}$")

    def test_same_value_same_replacement_and_key_matters(self):
        a, b = scrub.Scrubber(KEY), scrub.Scrubber(b"j" * 32)
        self.assertEqual(a.shape("session-42"), a.shape("session-42"))
        self.assertNotEqual(a.shape("session-42"), b.shape("session-42"))
        self.assertEqual(len(scrub.Scrubber().key), 32)


class Requests(unittest.TestCase):
    def req(self, url="/", headers=None, data="", method="GET"):
        return {"method": method, "url": url, "headers": headers or {"Host": "shop.example"}, "data": data}

    def test_cookies_authorization_and_session_headers(self):
        sc = scrub.Scrubber(KEY)
        h = {"Host": "shop.example", "Cookie": "SID=9ccc81a051d0; theme=dark; flag", "Authorization": "Bearer abc.DEF.123",
             "X-CSRF-Token": "tok3n-Value", "X-Client-Data": "CJa2yQEI", "User-Agent": "Mozilla/5.0 (X11)",
             "tracestate": "123@nr=0-1-4455667-889900-ab12cd34", "X-Dtpc": "5$12345_678h9vABC-0e0",
             "Accept-Language": "en-US,en;q=0.9"}
        method, target, headers, body = sc.request(self.req(headers=h))
        out = dict(headers)
        self.assertEqual([k for k, _ in headers], list(h))
        self.assertRegex(out["Cookie"], r"^SID=[0-9a-z]{12}; theme=[a-z]{4}; flag$")
        self.assertNotIn("9ccc81a051d0", out["Cookie"])
        self.assertTrue(out["Authorization"].startswith("Bearer ") and same_shape("abc.DEF.123", out["Authorization"][7:]))
        self.assertNotEqual(out["Authorization"], h["Authorization"])
        for name in ("X-CSRF-Token", "X-Client-Data", "tracestate", "X-Dtpc"):
            self.assertTrue(same_shape(h[name], out[name]) and out[name] != h[name], name)
        for name in ("Host", "User-Agent", "Accept-Language"):
            self.assertEqual(out[name], h[name])
        self.assertEqual(sc.hits["cookie"], 1)
        self.assertEqual(sc.hits["any"], 1)

    def test_emails_and_jwts_anywhere(self):
        sc = scrub.Scrubber(KEY)
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        h = {"Host": "shop.example", "Referer": "https://shop.example/account?email=jane.doe%40mail.example&page=2"}
        _m, target, headers, body = sc.request(self.req(
            url=f"/track?u=jane.doe@mail.example&t={jwt}", headers=h, data='hello jane.doe@mail.example, bye',
            method="POST"))
        everything = target + json.dumps(headers) + body
        self.assertNotIn("jane.doe", everything)
        self.assertNotIn("mail.example", everything)
        self.assertNotIn(jwt, everything)
        self.assertIn("page=2", dict(headers)["Referer"])
        self.assertRegex(body, r"^hello [a-z]{4}\.[a-z]{3}@[a-z]{4}\.example, bye$")
        _m, _t, headers, _b = sc.request(self.req(headers={"Cookie": "last_jane.doe@mail.example=1; a=b"}))
        self.assertNotIn("jane.doe", dict(headers)["Cookie"])
        self.assertRegex(dict(headers)["Cookie"], r"^[a-z]{4}_[a-z]{4}\.[a-z]{3}@[a-z]{4}\.example=\d; a=[a-z]$")

    def test_login_form_json_and_multipart(self):
        sc = scrub.Scrubber(KEY)
        form = "username=jdoe77&password=Secr3t%21&remember=1&returnUrl=%2Fhome"
        _m, _t, _h, body = sc.request(self.req("/account/login", {"Host": "shop.example",
                                                                   "Content-Type": "application/x-www-form-urlencoded"}, form, "POST"))
        pairs = dict(p.split("=", 1) for p in body.split("&"))
        self.assertTrue(same_shape("jdoe77", pairs["username"]) and pairs["username"] != "jdoe77")
        self.assertTrue(pairs["password"].endswith("%21") and pairs["password"] != "Secr3t%21")
        self.assertEqual((pairs["remember"], pairs["returnUrl"]), ("1", "%2Fhome"))

        doc = {"firstName": "Jana", "lastName": "Nováková", "phone": 420601234567, "name": "Jana N.",
               "address": {"city": "Brno", "zip": "60200"}, "items": [{"sku": "A-1", "qty": 2}], "subscribe": True}
        _m, _t, _h, body = sc.request(self.req("/api/register", {"Host": "shop.example", "Content-Type": "application/json"},
                                               json.dumps(doc), "POST"))
        new = json.loads(body)
        for k in ("firstName", "lastName", "name"):
            self.assertNotEqual(new[k], doc[k], k)
        self.assertNotEqual(new["phone"], doc["phone"])
        self.assertEqual(len(str(new["phone"])), 12)
        self.assertNotEqual(new["address"], doc["address"])
        self.assertEqual((new["items"], new["subscribe"]), (doc["items"], True))

        # Outside a sign-up or login flow a generic name is kept, a specific one is not.
        _m, _t, _h, body = sc.request(self.req("/api/cart", {"Host": "shop.example", "Content-Type": "application/json"},
                                               json.dumps({"name": "Blue mug", "email": "x"}), "POST"))
        new = json.loads(body)
        self.assertEqual(new["name"], "Blue mug")
        self.assertNotEqual(new["email"], "x")

        b = "XyZ"
        mp = (f"--{b}\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nann@mail.example\r\n"
              f"--{b}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nleave at door\r\n"
              f"--{b}\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nraw\r\n--{b}--\r\n")
        _m, _t, _h, body = sc.request(self.req("/signup", {"Host": "shop.example",
                                                            "Content-Type": f"multipart/form-data; boundary={b}"}, mp, "POST"))
        self.assertNotIn("ann@mail.example", body)
        self.assertIn("leave at door", body)
        self.assertIn("\r\n\r\nraw\r\n", body)
        self.assertEqual(body.count(f"--{b}"), 4)

    def test_query_tokens_and_untouched_requests(self):
        sc = scrub.Scrubber(KEY)
        _m, target, _h, _b = sc.request(self.req("/cb?code=ab12&csrf_token=Zz9&q=garden+chairs"))
        self.assertIn("q=garden+chairs", target)
        self.assertNotIn("csrf_token=Zz9", target)
        before = dict(sc.hits)
        r = self.req("/img/logo.png?v=3", {"Host": "shop.example", "Accept": "image/*"})
        self.assertEqual(sc.request(r), ("GET", "/img/logo.png?v=3", [("Host", "shop.example"), ("Accept", "image/*")], ""))
        self.assertEqual(dict(sc.hits), before)
        # A body that is not JSON although it starts like it stays as it is.
        self.assertEqual(sc.body("{not json", "application/json", False), "{not json")


def learned(requests, key=KEY):
    """A scrubber that has run the learning pass over requests, as run() does for one session."""
    learner = scrub.Scrubber(key, collect=True)
    for r in requests:
        learner.request(r)
    sc = scrub.Scrubber(key, learner.known, public=learner.public)
    sc.local = learner.pii - learner.public
    return sc, learner


class FreeText(unittest.TestCase):
    def test_phones_nested_json_encoded_emails_and_session_fields(self):
        sc = scrub.Scrubber(KEY)
        inner = json.dumps({"telephone": "+1-202-555-0142", "sku": "A-1"})
        _m, target, _h, body = sc.request({
            "method": "POST", "url": "/c?d=%7B%22to%22%3A%22jane.doe%40mail.example%22%7D&v=1.2.3%2B45678901&q=a+12345678",
            "headers": {"Content-Type": "application/json"},
            "data": json.dumps({"payload": inner, "note": "call +420 601 234 567", "css": "U+0000-00FF",
                                "_dynSessConf": "4689260992731219991"})})
        doc = json.loads(body)
        self.assertNotIn("555", doc["payload"])
        self.assertEqual(json.loads(doc["payload"])["sku"], "A-1")
        self.assertNotIn("601 234 567", doc["note"])
        self.assertRegex(doc["note"], r"^call \+\d{3} \d{3} \d{3} \d{3}$")
        self.assertEqual(doc["css"], "U+0000-00FF")
        self.assertNotEqual(doc["_dynSessConf"], "4689260992731219991")
        self.assertNotIn("jane.doe", target)
        self.assertIn("%22to%22%3A%22", target)
        self.assertTrue(target.endswith("&v=1.2.3%2B45678901&q=a+12345678"))
        self.assertGreaterEqual(sc.hits["json_nested"], 1)


class Cards(unittest.TestCase):
    def test_luhn_valid_numbers_anywhere_and_card_fields(self):
        sc = scrub.Scrubber(KEY)
        ts_luhn = next(str(t) for t in range(1719749441860, 1719749441880) if scrub.luhn_ok(str(t)))
        ts_other = next(str(t) for t in range(1719749441860, 1719749441880) if not scrub.luhn_ok(str(t)))
        _m, target, headers, body = sc.request({
            "method": "POST", "url": f"/pay?ts={ts_luhn}&t2={ts_other}&pan=12345&ccnum=99&acct_number=5550001",
            "headers": {"Content-Type": "application/json", "X-Ref": "4111 1111 1111 1111"},
            "data": json.dumps({"note": "card 4111-1111-1111-1111", "n": 4111111111111111, "same": 1111111111111111,
                                "cc_number": "x"})})
        doc = json.loads(body)
        q = dict(p.split("=", 1) for p in target.split("?", 1)[1].split("&"))
        for new, old in ((q["ts"], ts_luhn), (dict(headers)["X-Ref"], "4111 1111 1111 1111"),
                         (doc["note"][5:], "4111-1111-1111-1111"), (str(doc["n"]), "4111111111111111")):
            self.assertNotEqual(new, old)
            self.assertEqual(len(new), len(old))
            self.assertEqual(new[:6].replace(" ", "").replace("-", "")[:5], old[:6].replace(" ", "").replace("-", "")[:5])
            self.assertEqual(re.sub(r"\d", "9", new), re.sub(r"\d", "9", old))
            self.assertTrue(scrub.luhn_ok(re.sub(r"\D", "", new)))
        self.assertEqual(q["t2"], ts_other)
        # An address escaped twice ("%2540") is still an address.
        twice = sc.text("u=%26em%3Dabcdefghij%2540example.com%26dl%3D", "t_")
        self.assertNotIn("abcdefghij", twice)
        self.assertIn("%2540", twice)
        # After a percent escape ("%22" then the number), not inside one.
        enc = sc.text("%7B%22n%22%3A%224111111111111111%22%2C%22ip%22%3A%2281.2.69.160%22%7D", "t_")
        self.assertNotIn("4111111111111111", enc)
        self.assertNotIn("81.2.69.160", enc)
        self.assertTrue(enc.startswith("%7B%22n%22%3A%22411111") and enc.endswith("%22%7D"))
        for sep in ("%20", "+"):
            out = sc.text(f"q=4111{sep}1111{sep}1111{sep}1111&x=1", "t_")
            self.assertNotEqual(out, f"q=4111{sep}1111{sep}1111{sep}1111&x=1")
            self.assertEqual(out.count(sep), 3)
            self.assertTrue(scrub.luhn_ok(re.sub(r"\D", "", out.replace("%20", "")[2:-4])))
        self.assertEqual(doc["same"], 1111111111111111)
        for name, old in (("pan", "12345"), ("ccnum", "99"), ("acct_number", "5550001")):
            self.assertNotEqual(q[name], old)
        self.assertNotEqual(doc["cc_number"], "x")
        self.assertGreaterEqual(sc.hits["body_card"] + sc.hits["target_card"] + sc.hits["header_card"], 1)


class Echo(unittest.TestCase):
    def test_learned_ids_are_replaced_anywhere_and_consistently(self):
        vid, sess = "a1b2c3d4e5f6", "S3ss10nKeyZ"
        sc, learner = learned([
            {"method": "GET", "url": "/", "headers": {"Host": "a.example", "Cookie": f"vid={vid}; sess={sess}; lang=en; n=12345678"},
             "data": ""},
            {"method": "POST", "url": "/login", "headers": {}, "data": json.dumps({"token": "Tok9tok9tok9"})}])
        self.assertEqual(sc.known, {vid, sess, "12345678", "Tok9tok9tok9"})
        cookie = dict(sc.request({"method": "GET", "url": "/", "headers": {"Cookie": f"vid={vid}"}, "data": ""})[2])["Cookie"]
        _m, target, headers, body = sc.request({
            "method": "POST", "url": f"/v/{vid}/x?ref=%2F{sess}",
            "headers": {"X-Dtpc": f"5$1_{vid}-0e0", "Referer": f"https://a.example/p/{vid}", "Accept-Language": "en"},
            "data": json.dumps({"visitor": vid, "items": [{"lang": "en"}]})})
        everything = target + json.dumps(headers) + body
        for v in (vid, sess):
            self.assertNotIn(v, everything)
        new = cookie.split("=", 1)[1]
        self.assertTrue(same_shape(vid, new))
        self.assertEqual(target, f"/v/{new}/x?ref=%2F{sc.shape(sess)}")
        self.assertEqual(json.loads(body), {"visitor": new, "items": [{"lang": "en"}]})
        # A tracing header is replaced whole; the id inside it still maps as everywhere else.
        dtpc = dict(headers)["X-Dtpc"]
        self.assertTrue(same_shape(f"5$1_{vid}-0e0", dtpc))
        self.assertEqual(dtpc.split("_")[1].split("-")[0], new)
        self.assertEqual(dict(headers)["Accept-Language"], "en")
        self.assertGreaterEqual(sc.hits["echo"], 1)
        # Words and short runs are not learned as ids.
        self.assertFalse(scrub.ID_RUN("checkout"))
        self.assertFalse(scrub.ID_RUN("a1b2"))
        self.assertFalse(scrub.ID_RUN("x" * 30))
        self.assertTrue(scrub.ID_RUN("x" * 19 + "1"))

    def test_learning_covers_every_rule(self):
        """S2: a login from a flow form, a multipart field, a Referer query and an e-mail are learned and
        replaced where they reappear; categories are replaced but not learned."""
        b = "XyZ"
        session = [
            {"method": "POST", "url": "/account/login", "headers": {"Content-Type": "application/x-www-form-urlencoded"},
             "data": "username=marta.kowal&country=Poland"},
            {"method": "POST", "url": "/signup", "headers": {"Content-Type": f"multipart/form-data; boundary={b}"},
             "data": f"--{b}\r\nContent-Disposition: form-data; name=\"nickname\"\r\n\r\nzebrafan\r\n--{b}--\r\n"},
            {"method": "GET", "url": "/img/a.png",
             "headers": {"Referer": "https://shop.example/register?email=ola%40post.example&step=2"}, "data": ""},
        ]
        sc, learner = learned(session)
        self.assertTrue({"marta", "kowal", "zebrafan", "post"} <= sc.local)
        self.assertNotIn("Poland", sc.local)
        _m, target, headers, body = sc.request({
            "method": "GET", "url": "/users/marta.kowal/wishlist?by=zebrafan",
            "headers": {"Referer": "https://shop.example/u/marta.kowal"},
            "data": json.dumps({"note": "Hi zebrafan, see post office in Poland"})})
        everything = target + json.dumps(headers) + body
        for v in ("marta", "kowal", "zebrafan", "post"):
            self.assertNotIn(v, everything)
        self.assertIn("Poland", body)
        self.assertIn("wishlist", target)

    def test_site_names_and_browser_headers_are_kept(self):
        """S4: Host, Origin, User-Agent and Sec-CH-UA never change, and site names are not echoed anywhere."""
        h = {"Host": "www.1800shop.example", "Origin": "https://www.1800shop.example",
             "User-Agent": "Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36", "sec-ch-ua": '"Chromium";v="120"',
             ":authority": "www.1800shop.example",
             "Cookie": "REFERRER=https%3A%2F%2Fwww.1800shop.example%2F; vid=Chrome120000x0"}
        sc, learner = learned([{"method": "GET", "url": "/", "headers": h, "data": ""}])
        self.assertIn("1800shop", learner.known)  # learned from the cookie ...
        self.assertIn("1800shop", sc.public)  # ... but a site name
        _m, target, headers, _b = sc.request({"method": "GET", "url": "/go/1800shop", "headers": h, "data": ""})
        out = dict(headers)
        for k in ("Host", "Origin", "User-Agent", "sec-ch-ua", ":authority"):
            self.assertEqual(out[k], h[k], k)
        self.assertEqual(target, "/go/1800shop")
        self.assertNotIn("1800shop", out["Cookie"].split(";")[1])
        self.assertEqual(sc.hits["kept_header_changed"], 0)

    def test_client_addresses_and_per_person_ids(self):
        """S3: client IP headers, public IPs anywhere, per-person id parameters and path tokens."""
        sc = scrub.Scrubber(KEY)
        _m, target, headers, body = sc.request({
            "method": "POST",
            "url": "/reset-password/Zx81kq7Lm0Pq/confirm?uid=93a1&gclid=Cj0KCQiA&lat=50.08&q=shoes&page=2",
            "headers": {"X-Forwarded-For": "1.1.1.1, 10.0.0.1", "X-Real-IP": "81.2.69.160",
                        "Content-Type": "application/json", "Referer": "https://a.example/verify/8f2KcQ1x9AbCdEfGhIjKlMnOp"},
            "data": json.dumps({"client_id": "ab12", "where": {"latitude": 50.0875, "longitude": 14.42}, "ip": "81.2.69.160", "version": "4.1.0.2", "ua": "Chrome/126.0.0.0",
                                "lan": "192.168.1.10"})})
        out = dict(headers)
        xff = out["X-Forwarded-For"].split(", ")
        self.assertNotEqual(xff[0], "1.1.1.1")
        self.assertEqual(xff[1], "10.0.0.1")
        self.assertNotEqual(out["X-Real-IP"], "81.2.69.160")
        self.assertTrue(scrub.ipaddress.IPv4Address(out["X-Real-IP"]).is_global)
        self.assertNotIn("Zx81kq7Lm0Pq", target)
        self.assertTrue(target.startswith("/reset-password/") and target.split("?")[0].endswith("/confirm"))
        for v in ("uid=93a1", "gclid=Cj0KCQiA", "lat=50.08"):
            self.assertNotIn(v, target)
        self.assertTrue(target.endswith("&q=shoes&page=2"))
        self.assertNotIn("8f2KcQ1x9AbCdEfGhIjKlMnOp", out["Referer"])
        doc = json.loads(body)
        self.assertNotEqual(doc["client_id"], "ab12")
        self.assertNotEqual(doc["where"]["latitude"], 50.0875)
        self.assertIsInstance(doc["where"]["longitude"], float)
        self.assertNotEqual(doc["ip"], "81.2.69.160")
        self.assertEqual((doc["version"], doc["ua"]), ("4.1.0.2", "Chrome/126.0.0.0"))
        self.assertEqual(doc["lan"], "192.168.1.10")

    def test_hex_stays_hex(self):
        """F1: hashes and UUIDs keep their hex alphabet; other runs use all letters."""
        sc = scrub.Scrubber(KEY)
        uuid = "550e8400-e29b-41d4-a716-446655440000"
        for v in (uuid, uuid.upper(), "9ccc81a051d086e47959690dd5c1a34d"):
            out = sc.shape(v)
            self.assertTrue(same_shape(v, out))
            self.assertRegex(out, r"^[0-9a-fA-F-]+$")
        many = "".join(sc.shape(f"zq{i}x") for i in range(200))
        self.assertRegex(many, r"[g-z]")
        # A hex-looking word without a digit is a word.
        self.assertTrue(any(sc.shape(w)[0] > "f" for w in ("face", "bead", "cafe", "deed", "fade", "dace", "abbe")))

    def test_content_length_follows_the_body(self):
        """F2: re-serialised JSON keeps Content-Length true; untouched or same-length bodies keep it as recorded."""
        sc = scrub.Scrubber(KEY)
        data = '{"email": "a@b.example",  "n": 1}'
        h = {"Content-Type": "application/json", "Content-Length": str(len(data))}
        _m, _t, headers, body = sc.request({"method": "POST", "url": "/x", "headers": h, "data": data})
        self.assertEqual(dict(headers)["Content-Length"], str(len(body.encode())))
        self.assertEqual(sc.hits["json_reformatted"], 1)
        compact = '{"email":"a@b.example","n":1}'
        _m, _t, headers, body = sc.request({"method": "POST", "url": "/x", "headers": {
            "Content-Type": "application/json", "Content-Length": "999"}, "data": compact})
        self.assertEqual(len(body), len(compact))
        self.assertEqual(dict(headers)["Content-Length"], "999")
        self.assertEqual(sc.hits["json_reformatted"], 1)


class Files(unittest.TestCase):
    def test_run_writes_records_and_a_report_without_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = pathlib.Path(tmp) / "raw"
            raw.mkdir()
            reqs = [{"method": "GET", "url": "/", "headers": {"Host": "a.example", "Cookie": "s=1234; vid=Vv77aa88bb99"}, "data": ""},
                    {"method": "POST", "url": "/login", "headers": {"Host": "a.example", "Content-Type": "application/json"},
                     "data": json.dumps({"email": "bob@mail.example", "password": "hunter2"})},
                    {"method": "GET", "url": "/about", "headers": {"Host": "a.example"}, "data": ""}]
            # Another session of the site repeats the visitor id without a cookie.
            other = [{"method": "GET", "url": "/t/Vv77aa88bb99.gif", "headers": {"Host": "a.example"}, "data": ""}]
            (raw / "browsing_2024_a.json").write_text(json.dumps(reqs), encoding="utf-8")
            (raw / "browsing_2024_b.json").write_text(json.dumps(other), encoding="utf-8")
            (raw / "notes.txt").write_text("ignored", encoding="utf-8")
            for jobs in (1, 2):
                out, rep = pathlib.Path(tmp) / f"o{jobs}.jsonl.gz", pathlib.Path(tmp) / f"r{jobs}.json"
                r = scrub.run(str(raw), str(out), str(rep), jobs)
                self.assertEqual((r["files"], r["requests"], r["written"], r["known_id_runs"]), (2, 4, 4, 1))
                self.assertEqual(r["touched"]["any"]["requests"], 3)
                self.assertEqual(r["touched"]["echo"]["requests"], 1)
                self.assertAlmostEqual(r["touched"]["any"]["share"], 3 / 4, places=5)
                text = gzip.open(out, "rt", encoding="utf-8").read()
                lines = [json.loads(x) for x in text.splitlines()]
                self.assertEqual([x["id"] for x in lines], [f"openappsec-legitimate/browsing_2024_a/{i}" for i in range(3)]
                                 + ["openappsec-legitimate/browsing_2024_b/0"])
                self.assertEqual({(x["source"], x["licence"], x["label"]) for x in lines},
                                 {("openappsec-legitimate", "Apache-2.0", "benign")})
                self.assertEqual([x["group"] for x in lines], ["browsing_2024_a"] * 3 + ["browsing_2024_b"])
                self.assertEqual([x["request"]["body_state"] for x in lines], ["none", "complete", "none", "none"])
                for secret in ("1234", "bob@", "hunter2", "Vv77aa88bb99"):
                    self.assertNotIn(secret, text)
                    self.assertNotIn(secret, rep.read_text())
                self.assertFalse(re.search(r"mail\.example", text))


class Audit(unittest.TestCase):
    """training/scripts/audit_scrubbed.py: its detectors, and what survives scrubbing."""

    def test_detectors_and_survivors(self):
        import audit_scrubbed as audit

        self.assertEqual({k: len(v) for k, v in audit.find("mail ann%40post.example or bo@x.example").items()}, {"email": 2})
        self.assertEqual(len(audit.find("call +420 601 234 567 or %2B4915112345678")["phone"]), 2)
        self.assertEqual(len(audit.find("4111 1111 1111 1111 and 4111111111111112 and 1111111111111111")["card"]), 1)
        self.assertEqual(audit.find("x=%2281.2.69.160%22")["ipv4"], ["81.2.69.160"])
        # A number after an escape: the escape's digits are not part of it.
        self.assertNotIn("card", audit.find("%2241111111111111111%22"))
        self.assertEqual(audit.find("at 81.2.69.160, not 10.1.2.3, 999.1.1.1, 8.8.8.8, Chrome/126.0.0.0, "
                                    "version 5.12.80.1")["ipv4"], ["81.2.69.160"])
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            raw = t / "raw"
            raw.mkdir()
            reqs = [{"method": "POST", "url": "/account/login?next=%2F",
                     "headers": {"Host": "81.2.69.160", "User-Agent": "Chrome/120.0.0.0", "X-Forwarded-For": "81.2.69.161",
                                 "Content-Type": "application/x-www-form-urlencoded"},
                     "data": "email=ann%40post.example&phone=%2B420601234567&password=x"},
                    # A server address in Origin, which the scrubber keeps on purpose: the audit still reports it.
                    {"method": "POST", "url": "/contact", "headers": {"Host": "a.example", "Origin": "http://81.2.69.162",
                                                                      "Content-Type": "application/json"},
                     "data": json.dumps({"message": "ring me on +420 777 123 456, card 4111 1111 1111 1111"})}]
            (raw / "browsing_2024_a.json").write_text(json.dumps(reqs), encoding="utf-8")
            scrub.run(str(raw), str(t / "o.jsonl.gz"), str(t / "r.json"), 1)
            rep = audit.audit(str(raw), str(t / "o.jsonl.gz"), str(t / "a.json"), 5, str(t / "s.jsonl"))
            self.assertEqual(rep["requests"], 2)
            got = {k: (v["found"], v["survived"]) for k, v in rep["detectors"].items()}
            self.assertEqual(got, {"card": (1, 0), "email": (1, 0), "ipv4": (2, 1), "phone": (2, 0)})
            self.assertEqual(rep["detectors"]["ipv4"]["survived_in"], {"origin": 1})
            self.assertEqual(rep["sample"], 1)
            self.assertNotIn("1111", (t / "a.json").read_text())
            self.assertNotIn("81.2.69", (t / "a.json").read_text())
            # Records that do not match the raw requests are refused.
            (raw / "browsing_2024_b.json").write_text(json.dumps(reqs[:1]), encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.audit(str(raw), str(t / "o.jsonl.gz"), str(t / "a2.json"))


class Select(unittest.TestCase):
    """training/scripts/transfer_select.py (needs shrike_core, as the rest of this suite)."""

    def test_dedup_reference_and_cap(self):
        import hashlib

        from shrike_training import dedup, extract, records

        spec = importlib.util.spec_from_file_location("transfer_select", HERE.parent / "scripts" / "transfer_select.py")
        sel = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sel)

        def rec(i, target):
            return records.request_record(id=f"s/g/{i}", source="s", licence="Apache-2.0", label="benign", group="g",
                                          method=b"GET", target=target, headers=[(b"Host", b"a.example")], body=b"",
                                          body_state="none")

        def key(r):
            return dedup.key(extract.fields_of(r)[0])

        recs = [rec(0, b"/a?x=1"), rec(1, b"/a?x=2"), rec(2, b"/b"), rec(3, b"/c"), rec(4, b"/d"), rec(5, b"/e")]
        # /a?x=1 and /a?x=2 fold to one key (digits become 0): the second is a duplicate.
        self.assertEqual(key(recs[0]), key(recs[1]))
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            records.write_jsonl_gz(t / "in.jsonl.gz", recs)
            for s, ks in (("train", [key(recs[2])]), ("validation", []), ("test", [key(recs[3])])):
                records.write_jsonl_gz(t / "work" / "split" / f"{s}.jsonl.gz", [{"dedup_key": k} for k in ks])
            from shrike_training import windows
            ext = {"report": {"shrike_core": windows.versions()}}
            # The reference's keys must come from this normaliser (#298 review S1).
            (t / "work" / "extract").mkdir()
            ext["report"]["shrike_core"]["normaliser_version"] -= 1
            (t / "work" / "extract" / "stage.json").write_text(json.dumps(ext))
            with self.assertRaisesRegex(ValueError, "no key would match"):
                sel.select(t / "in.jsonl.gz", t / "work", t / "out.jsonl.gz", t / "rep.json")
            ext["report"]["shrike_core"]["normaliser_version"] += 1
            (t / "work" / "extract" / "stage.json").write_text(json.dumps(ext))
            rep = sel.select(t / "in.jsonl.gz", t / "work", t / "out.jsonl.gz", t / "rep.json", cap=2, salt="s1")
            self.assertEqual((rep["records"], rep["duplicates"], rep["in_reference"], rep["candidates"], rep["written"]),
                             (6, 1, 2, 3, 2))
            ranked = sorted((hashlib.sha256(("s1" + key(r)).encode()).hexdigest(), r["id"]) for r in (recs[0], recs[4], recs[5]))
            want = [r["id"] for r in recs if r["id"] in {i for _h, i in ranked[:2]}]
            self.assertEqual([r["id"] for r in records.read_jsonl_gz(t / "out.jsonl.gz")], want)
            self.assertEqual(json.loads((t / "rep.json").read_text())["output_sha256"], rep["output_sha256"])
            self.assertEqual(rep["normaliser"]["reference"], rep["normaliser"]["current"])


if __name__ == "__main__":
    unittest.main()
