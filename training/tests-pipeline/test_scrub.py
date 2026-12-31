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


class Echo(unittest.TestCase):
    def test_learned_ids_are_replaced_anywhere_and_consistently(self):
        sc = scrub.Scrubber(KEY)
        vid, sess = "a1b2c3d4e5f6", "S3ss10nKeyZ"
        sc.learn({"method": "GET", "url": "/", "headers": {"Cookie": f"vid={vid}; sess={sess}; lang=en; n=12345678"}, "data": ""})
        sc.learn({"method": "POST", "url": "/login", "headers": {}, "data": json.dumps({"token": "Tok9tok9tok9"})})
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
        # Words and short runs are not learned.
        self.assertFalse(scrub.ID_RUN("checkout"))
        self.assertFalse(scrub.ID_RUN("a1b2"))
        self.assertTrue(scrub.ID_RUN("x" * 20))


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
            rep = sel.select(t / "in.jsonl.gz", t / "work", t / "out.jsonl.gz", t / "rep.json", cap=2, salt="s1")
            self.assertEqual((rep["records"], rep["duplicates"], rep["in_reference"], rep["candidates"], rep["written"]),
                             (6, 1, 2, 3, 2))
            ranked = sorted((hashlib.sha256(("s1" + key(r)).encode()).hexdigest(), r["id"]) for r in (recs[0], recs[4], recs[5]))
            want = [r["id"] for r in recs if r["id"] in {i for _h, i in ranked[:2]}]
            self.assertEqual([r["id"] for r in records.read_jsonl_gz(t / "out.jsonl.gz")], want)
            self.assertEqual(json.loads((t / "rep.json").read_text())["output_sha256"], rep["output_sha256"])


if __name__ == "__main__":
    unittest.main()
