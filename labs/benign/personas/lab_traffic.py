#!/usr/bin/env python3
"""Benign traffic for the lab: automated personas using the lab's apps.

Each persona is a thread with its own browser or client identity (user
agent, language, loopback source address 127.x.y.z, cookies) and a
behaviour: anonymous reader, signed-in member, API client, mobile user,
sync client (rclone and desktop WebDAV clients), crawler, administrator,
or a "fumbler" who mistypes passwords and URLs.
Personas live a few minutes and are replaced by new ones, so a run sees
many distinct clients. Every input is synthetic (labdata.py); every
request goes to the lab's own nginx on this host and nowhere else.

Usage: lab_traffic.py --accounts FILE --duration SECONDS [--personas N]
                      [--stats FILE] [--seed N]

Writes request counts (app, action, HTTP status; per minute) to --stats.
It never records request or response content.
"""

import argparse
import base64
import collections
import html
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import requests
from requests.adapters import HTTPAdapter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labdata as d  # noqa: E402
import rclone_lab  # noqa: E402

TIMEOUT = 30
APPS = ["wp", "git", "wiki", "cloud", "todo", "rest", "graphql", "www", "dufs", "files", "dav", "filer", "s3"]
# User agents of WebDAV clients, for the "sync" kind.
DAV_CLIENTS = [
    "Microsoft-WebDAV-MiniRedir/10.0.19045", "WebDAVFS/3.0.0 (03008000) Darwin/23.6.0 (arm64)",
    "gvfs/1.50.4", "davfs2/1.7.0 neon/0.32.5", "Cyberduck/9.1.2.42722 (Mac OS X/15.1) (arm64)",
    "WinSCP/6.3.5 neon/0.33.0", "Dolphin/24.12 KIO/6.8",
]


def host(app):
    return f"http://{app}.lab.test"


class SourceAdapter(HTTPAdapter):
    """Connects from a given local address (any 127.0.0.0/8 address works
    on Linux's loopback without configuration)."""

    def __init__(self, source, **kw):
        self.source = source
        super().__init__(**kw)

    def init_poolmanager(self, *a, **kw):
        kw["source_address"] = (self.source, 0)
        return super().init_poolmanager(*a, **kw)


class Stats:
    def __init__(self, start):
        self.start = start
        self.lock = threading.Lock()
        self.total = collections.Counter()
        self.minutes = collections.Counter()
        self.clients = set()

    def add(self, app, action, status):
        minute = int((time.time() - self.start) // 60)
        cls = status if isinstance(status, str) else f"{status // 100}xx"
        with self.lock:
            self.total[(app, action, str(status))] += 1
            self.minutes[(minute, app, cls)] += 1

    def dump(self, path, extra):
        with self.lock:
            out = dict(extra)
            out["requests"] = sum(self.total.values())
            out["distinct_clients"] = len(self.clients)
            out["by_app_action_status"] = [
                {"app": a, "action": act, "status": s, "count": n}
                for (a, act, s), n in sorted(self.total.items())
            ]
            out["per_minute"] = [
                {"minute": m, "app": a, "status_class": c, "count": n}
                for (m, a, c), n in sorted(self.minutes.items())
            ]
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(out, f, indent=1)
        os.replace(tmp, path)


def tok(pattern, text):
    m = re.search(pattern, text)
    return m.group(1) if m else ""


def field(text, name):
    """Value of the <input> named `name`, whatever the attribute order."""
    m = re.search(r'<input[^>]*\bname="%s"[^>]*>' % re.escape(name), text)
    return html.unescape(tok(r'\bvalue="([^"]*)"', m.group(0))) if m else ""


class Persona:
    KINDS = [("reader", 30), ("member", 25), ("api", 15), ("mobile", 12),
             ("fumbler", 8), ("sync", 8), ("crawler", 5), ("admin", 5)]

    def __init__(self, n, rng, accounts, stats, deadline):
        self.n = n
        self.rng = rng
        self.acc = accounts
        self.stats = stats
        self.deadline = deadline
        self.kind = rng.choices([k for k, _ in self.KINDS], [w for _, w in self.KINDS])[0]
        self.locale, self.lang = rng.choice(d.LOCALES)
        if self.kind == "api":
            self.ua = rng.choice(d.CLIENTS)
        elif self.kind == "sync":
            self.ua = rng.choice(DAV_CLIENTS)
        elif self.kind == "mobile":
            self.ua = rng.choice(d.MOBILE)
        elif self.kind == "crawler":
            self.ua = rng.choice(d.CRAWLERS)
        else:
            self.ua = rng.choice(d.BROWSERS)
        self.ip = f"127.{rng.randint(1, 254)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        self.s = requests.Session()
        ad = SourceAdapter(self.ip, pool_maxsize=2)
        self.s.mount("http://", ad)
        self.s.headers.update({"User-Agent": self.ua, "Accept-Language": self.locale})
        if self.kind in ("reader", "member", "mobile", "fumbler", "admin"):
            self.s.headers.update({
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
                "Accept-Encoding": "gzip, deflate",
            })
            if rng.random() < 0.5:
                self.s.headers["DNT"] = "1"
            if "Chrome" in self.ua and rng.random() < 0.8:
                self.s.headers.update({"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin",
                                       "Upgrade-Insecure-Requests": "1"})
        # The account this persona signs in with, if any (same index in every app).
        self.ai = rng.randrange(1_000_000)
        self.think = rng.choice([0.3, 0.7, 1.5, 3.0])
        # The sync persona's local folder and its place on each remote.
        self.local = None
        self.synced = set()
        self.syncdir = f"{d.ascii_slug(d.words(rng, 'en', rng.randint(1, 2)))}-{uuid.UUID(int=rng.getrandbits(128)).hex[:8]}"
        with stats.lock:
            stats.clients.add((self.ip, self.ua))

    # -- helpers ---------------------------------------------------------------

    def account(self, app):
        users = self.acc.get(app, {}).get("users") or []
        return users[self.ai % len(users)] if users else None

    def pause(self, scale=1.0):
        time.sleep(min(self.rng.expovariate(1 / (self.think * scale)), 15))

    def req(self, app, action, method, path, **kw):
        if time.time() > self.deadline:
            raise TimeoutError
        url = path if path.startswith("http") else host(app) + path
        kw.setdefault("timeout", TIMEOUT)
        try:
            r = self.s.request(method, url, **kw)
        except requests.RequestException:
            self.stats.add(app, action, "error")
            return None
        self.stats.add(app, action, r.status_code)
        return r

    def get(self, app, action, path, **kw):
        return self.req(app, action, "GET", path, **kw)

    def text(self, r):
        return r.text if r is not None and r.ok else ""

    def q(self):
        if self.kind == "fumbler" and self.rng.random() < 0.3:
            return self.rng.choice(["", " ", "a", "??", "ž", d.words(self.rng, self.lang, 1)[::-1], "%", "teh garden"])
        return d.search_query(self.rng, self.lang)

    # -- WordPress -------------------------------------------------------------

    def wp(self):
        r = self.rng
        wp = self.acc.get("wp", {})
        posts = wp.get("posts") or [1]
        self.get("wp", "browse", "/")
        for _ in range(r.randint(1, 4)):
            choice = r.random()
            if choice < 0.5:
                self.get("wp", "browse", f"/?p={r.choice(posts)}")
            elif choice < 0.65:
                self.get("wp", "search", "/", params={"s": self.q()})
            elif choice < 0.75:
                self.get("wp", "browse", f"/?cat={r.choice(wp.get('categories') or [1])}")
            elif choice < 0.82:
                self.get("wp", "browse", f"/page/{r.randint(2, 6)}/")
            elif choice < 0.88:
                self.get("wp", "feed", r.choice(["/feed/", "/comments/feed/", f"/?p={r.choice(posts)}&feed=rss2"]))
            else:
                self.get("wp", "asset", r.choice([
                    "/wp-includes/css/dist/block-library/style.min.css?ver=6.7.1",
                    "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1",
                    "/wp-includes/js/wp-emoji-release.min.js?ver=6.7.1",
                    "/wp-content/themes/twentytwentyfive/style.css?ver=1.0"]))
            self.pause()
        if self.kind in ("member", "mobile", "reader") and r.random() < 0.35:
            pid = r.choice(posts)
            self.get("wp", "browse", f"/?p={pid}")
            self.pause(2)
            self.req("wp", "comment", "POST", "/wp-comments-post.php", data={
                "comment": d.paragraph(r, self.lang, r.randint(1, 3)), "author": d.name(r),
                "email": d.email(r), "url": r.choice(["", "", "https://www.lab.test/~" + d.username(r)]),
                "submit": "Post Comment", "comment_post_ID": pid, "comment_parent": "0",
            })
        if self.kind in ("member", "admin", "fumbler") and r.random() < 0.5:
            self.wp_login()

    def wp_login(self):
        r = self.rng
        a = self.account("wp")
        if not a:
            return
        self.get("wp", "login", "/wp-login.php")
        tries = [d.wrong_password(r, a["password"])] if self.kind == "fumbler" or r.random() < 0.1 else []
        tries.append(a["password"])
        for pw in tries:
            self.pause()
            self.req("wp", "login", "POST", "/wp-login.php", data={
                "log": a["username"] if r.random() < 0.8 else a["username"].upper(), "pwd": pw,
                "rememberme": r.choice(["forever", ""]), "wp-submit": "Log In",
                "redirect_to": "http://wp.lab.test/wp-admin/", "testcookie": "1"})
        for path in r.sample(["/wp-admin/", "/wp-admin/edit.php", "/wp-admin/profile.php",
                              "/wp-admin/edit-comments.php", "/wp-admin/upload.php"], r.randint(1, 3)):
            self.get("wp", "admin", path)
            self.pause()
        if r.random() < 0.5:
            self.req("wp", "ajax", "POST", "/wp-admin/admin-ajax.php", data={
                "data[wp-refresh-post-lock][post_id]": str(r.randint(1, 60)), "interval": "60",
                "_nonce": uuid.uuid4().hex[:10], "action": "heartbeat", "screen_id": "dashboard", "has_focus": "true"})
        self.get("wp", "login", "/wp-login.php", params={"action": "logout", "_wpnonce": uuid.uuid4().hex[:10]})

    def wp_api(self):
        r = self.rng
        wp = self.acc.get("wp", {})
        self.get("wp", "api", "/wp-json/wp/v2/posts", params={
            "search": self.q(), "per_page": r.choice([5, 10, 20, 100]), "page": r.randint(1, 3),
            **({"_embed": "1"} if r.random() < 0.3 else {}), **({"orderby": "date", "order": "asc"} if r.random() < 0.2 else {})})
        self.get("wp", "api", r.choice(["/wp-json/", "/wp-json/wp/v2/categories", "/wp-json/wp/v2/users",
                                        f"/wp-json/wp/v2/comments?post={r.choice(wp.get('posts') or [1])}",
                                        "/wp-json/wp/v2/types", "/wp-json/oembed/1.0/embed?url=http%3A%2F%2Fwp.lab.test%2F"]))
        a = self.account("wp")
        if not a or not a.get("app_password"):
            return
        auth = (a["username"], a["app_password"])
        p = self.req("wp", "api_write", "POST", "/wp-json/wp/v2/posts", auth=auth, json={
            "title": d.words(r, self.lang, 4).title(), "status": "draft",
            "content": f"<!-- wp:paragraph --><p>{d.paragraph(r, self.lang)}</p><!-- /wp:paragraph -->",
            "excerpt": d.sentence(r, self.lang), "tags": []})
        if r.random() < 0.5:
            name, data, ctype = d.a_file(r)
            if ctype in ("image/png", "application/pdf", "text/plain", "text/csv"):
                m = self.req("wp", "upload", "POST", "/wp-json/wp/v2/media", auth=auth,
                             files={"file": (name, data, ctype)}, data={"alt_text": d.words(r), "caption": d.sentence(r)})
                if m is not None and m.status_code == 201 and r.random() < 0.5:
                    self.req("wp", "api_write", "DELETE", f"/wp-json/wp/v2/media/{m.json()['id']}", auth=auth, params={"force": "true"})
        if p is not None and p.status_code == 201:
            pid = p.json()["id"]
            self.req("wp", "api_write", "POST", f"/wp-json/wp/v2/posts/{pid}", auth=auth,
                     json={"content": f"<p>{d.paragraph(r, self.lang)}</p>"})
            if r.random() < 0.6:
                self.req("wp", "api_write", "DELETE", f"/wp-json/wp/v2/posts/{pid}", auth=auth, params={"force": "true"})

    # -- Gitea -----------------------------------------------------------------

    def gitea(self):
        r = self.rng
        repos = self.acc.get("gitea", {}).get("repos") or []
        self.get("git", "browse", r.choice(["/", "/explore/repos", "/explore/users"]))
        for _ in range(r.randint(1, 5)):
            if not repos:
                break
            o, n = r.choice(repos)
            path = r.choice([f"/{o}/{n}", f"/{o}/{n}/src/branch/main", f"/{o}/{n}/issues?state=open&type=all&sort=newest",
                             f"/{o}/{n}/commits/branch/main", f"/{o}/{n}/raw/branch/main/README.md", f"/{o}",
                             f"/{o}/{n}/issues/{r.randint(1, 5)}", f"/{o}/{n}/activity", f"/{o}/{n}/branches"])
            self.get("git", "browse", path)
            self.pause()
        if r.random() < 0.4:
            self.get("git", "search", "/explore/repos", params={"q": self.q(), "sort": r.choice(["recentupdate", "alphabetically", "moststars"]), "page": r.randint(1, 2)})
        if self.kind in ("member", "admin", "fumbler") and r.random() < 0.5:
            self.gitea_login()

    def gitea_login(self):
        r = self.rng
        a = self.account("gitea")
        if not a:
            return
        page = self.get("git", "login", "/user/login")
        csrf = field(self.text(page), "_csrf") or tok(r'csrfToken: \'([^\']+)\'', self.text(page))
        pws = [d.wrong_password(r, a["password"])] if self.kind == "fumbler" else []
        pws.append(a["password"])
        for pw in pws:
            self.pause()
            res = self.req("git", "login", "POST", "/user/login",
                           data={"_csrf": csrf, "user_name": a["username"], "password": pw, "remember": r.choice(["on", ""])})
            csrf = field(self.text(res), "_csrf") or csrf
        home = self.get("git", "browse", "/")
        csrf = tok(r'name="_csrf" content="([^"]+)"', self.text(home)) or tok(r'csrfToken: \'([^\']+)\'', self.text(home)) or csrf
        for path in r.sample(["/notifications", "/issues", "/pulls", "/user/settings", "/repo/create", f"/{a['username']}?tab=stars"], 2):
            self.get("git", "browse", path)
            self.pause()
        repos = [x for x in self.acc["gitea"]["repos"] if x[0] == a["username"]]
        if repos and r.random() < 0.6:
            o, n = r.choice(repos)
            self.req("git", "form", "POST", f"/{o}/{n}/issues/new", data={
                "_csrf": csrf, "title": d.sentence(r, self.lang)[:80], "content": d.markdown(r, self.lang),
                "label_ids": "", "milestone_id": "", "project_id": "", "assignee_ids": ""})
        if self.kind == "admin" and r.random() < 0.5:
            self.get("git", "admin", r.choice(["/-/admin", "/-/admin/users", "/-/admin/repos", "/-/admin/config"]))
        self.req("git", "login", "POST", "/user/logout", data={"_csrf": csrf})

    def gitea_api(self):
        r = self.rng
        g = self.acc.get("gitea", {})
        a = self.account("gitea")
        h = {"Authorization": f"token {a['token']}", "Accept": "application/json"} if a and a.get("token") else {}
        self.get("git", "api", "/api/v1/repos/search", params={"q": self.q(), "limit": r.choice([10, 20, 50]), "page": r.randint(1, 2)}, headers=h)
        if not g.get("repos"):
            return
        o, n = r.choice(g["repos"])
        self.get("git", "api", f"/api/v1/repos/{o}/{n}/issues", params={"state": r.choice(["open", "closed", "all"]), "page": 1, "limit": 20}, headers=h)
        self.get("git", "api", r.choice([f"/api/v1/repos/{o}/{n}", f"/api/v1/repos/{o}/{n}/branches",
                                         f"/api/v1/repos/{o}/{n}/contents", f"/api/v1/users/{o}", "/api/v1/version"]), headers=h)
        if not h:
            return
        own = [x for x in g["repos"] if x[0] == a["username"]]
        if own:
            o, n = r.choice(own)
            iss = self.req("git", "api_write", "POST", f"/api/v1/repos/{o}/{n}/issues", headers=h,
                           json={"title": d.sentence(r, self.lang)[:80], "body": d.markdown(r, self.lang)})
            if iss is not None and iss.status_code == 201:
                num = iss.json()["number"]
                self.req("git", "api_write", "POST", f"/api/v1/repos/{o}/{n}/issues/{num}/comments", headers=h,
                         json={"body": d.paragraph(r, self.lang)})
                self.req("git", "api_write", "PATCH", f"/api/v1/repos/{o}/{n}/issues/{num}", headers=h,
                         json={"state": r.choice(["closed", "open"]), "title": d.sentence(r)[:60]})
            if r.random() < 0.4:
                name, data, _ = d.a_file(r)
                f = self.req("git", "api_write", "POST", f"/api/v1/repos/{o}/{n}/contents/notes/{uuid.uuid4().hex[:6]}-{name}",
                             headers=h, json={"content": base64.b64encode(data).decode(), "message": d.sentence(r),
                                              "author": {"name": d.name(r), "email": d.email(r)}})
                if f is not None and f.status_code == 201 and r.random() < 0.5:
                    c = f.json()["content"]
                    self.req("git", "api_write", "DELETE", f"/api/v1/repos/{o}/{n}/contents/{c['path']}", headers=h,
                             json={"sha": c["sha"], "message": "remove " + c["name"]})
        if r.random() < 0.1:
            self.git_clone(r.choice(g["repos"]))

    def git_clone(self, repo):
        o, n = repo
        with tempfile.TemporaryDirectory() as tmp:
            try:
                st = subprocess.run(["git", "-c", "http.userAgent=git/2.39.5", "clone", "-q", "--depth", "1",
                                     f"http://git.lab.test/{o}/{n}.git", tmp + "/r"],
                                    capture_output=True, timeout=60).returncode
            except (OSError, subprocess.TimeoutExpired):
                st = -1
        self.stats.add("git", "clone", 200 if st == 0 else "error")

    # -- MediaWiki -------------------------------------------------------------

    def wiki(self):
        r = self.rng
        pages = self.acc.get("wiki", {}).get("pages") or ["Main_Page"]
        self.get("wiki", "browse", "/index.php", params={"title": "Main_Page"})
        for _ in range(r.randint(1, 5)):
            t = r.choice(pages)
            c = r.random()
            if c < 0.45:
                self.get("wiki", "browse", "/index.php", params={"title": t})
            elif c < 0.55:
                self.get("wiki", "browse", "/index.php", params={"title": t, "action": r.choice(["history", "info", "raw"])})
            elif c < 0.62:
                self.get("wiki", "browse", "/index.php", params={"title": "Special:Random"})
            elif c < 0.7:
                self.get("wiki", "browse", "/index.php", params={"title": "Special:RecentChanges", "days": r.choice([1, 7, 30]), "limit": r.choice([50, 100, 250])})
            elif c < 0.8:
                self.get("wiki", "asset", "/load.php", params={"lang": self.lang, "modules": r.choice(["startup", "site.styles", "skins.vector.styles.legacy", "jquery,mediawiki.base"]), "only": r.choice(["scripts", "styles"]), "skin": "vector"})
            else:
                q = self.q()
                for i in range(1, min(len(q), 5) + 1):  # typeahead
                    self.get("wiki", "search", "/api.php", params={"action": "opensearch", "format": "json", "formatversion": "2", "search": q[:i], "namespace": "0", "limit": "10"})
                self.get("wiki", "search", "/index.php", params={"search": q, "title": "Special:Search", r.choice(["go", "fulltext"]): r.choice(["Go", "1"])})
            self.pause()
        if self.kind in ("member", "fumbler", "admin") or r.random() < 0.08:
            self.wiki_edit(r.choice(pages))

    def wiki_edit(self, title):
        r = self.rng
        a = self.account("wiki")
        if a and self.kind != "reader":
            page = self.get("wiki", "login", "/index.php", params={"title": "Special:UserLogin"})
            lt = field(self.text(page), "wpLoginToken")
            self.pause()
            pw = d.wrong_password(r, a["password"]) if self.kind == "fumbler" and r.random() < 0.5 else a["password"]
            self.req("wiki", "login", "POST", "/index.php", params={"title": "Special:UserLogin"}, data={
                "wpName": a["username"], "wpPassword": pw, "wpLoginToken": lt, "wpRemember": r.choice(["1", ""]),
                "authAction": "login", "title": "Special:UserLogin", "force": "", "wploginattempt": "Log in"})
        page = self.get("wiki", "edit", "/index.php", params={"title": title, "action": "edit"})
        t = self.text(page)
        et = field(t, "wpEditToken")
        if not et:
            return
        self.pause(3)
        old = tok(r'<textarea[^>]*name="wpTextbox1"[^>]*>(.*?)</textarea>', t.replace("\n", "\u0001")).replace("\u0001", "\n")
        old = html.unescape(old)
        new = old + f"\n\n{d.paragraph(r, self.lang)}\n"
        if r.random() < 0.3:
            new += f"\n<syntaxhighlight lang=\"bash\">\n{r.choice(d.SNIPPETS)}\n</syntaxhighlight>\n"
        fields = {"wpTextbox1": new, "wpSummary": r.choice(["", "typo", "+ section", d.words(r, self.lang, 3)]),
                  "wpEditToken": et, "wpStarttime": field(t, "wpStarttime"),
                  "wpEdittime": field(t, "wpEdittime"), "wpUltimateParam": "1",
                  "wpUnicodeCheck": field(t, "wpUnicodeCheck") or "\u2133\U0001d4b2\u2665\U0001d4ca\U0001d4c3\U0001d4be\U0001d4b8\u2134\U0001d4b9\u212f",
                  "model": "wikitext", "format": "text/x-wiki", "wpSave": "Save changes"}
        if r.random() < 0.2:
            fields.pop("wpSave")
            fields["wpPreview"] = "Show preview"
        # MediaWiki's edit form is multipart/form-data.
        self.req("wiki", "edit", "POST", "/index.php", params={"title": title, "action": "submit"},
                 files={k: (None, v) for k, v in fields.items()})

    def wiki_api(self):
        r = self.rng
        pages = self.acc.get("wiki", {}).get("pages") or ["Main_Page"]
        titles = "|".join(r.sample(pages, min(len(pages), r.randint(1, 4))))
        self.get("wiki", "api", "/api.php", params=r.choice([
            {"action": "query", "prop": "revisions|info", "titles": titles, "rvprop": "content|timestamp", "rvslots": "main", "format": "json", "formatversion": "2"},
            {"action": "query", "list": "recentchanges", "rcprop": "title|user|timestamp|sizes", "rclimit": r.choice([10, 50, 500]), "format": "json"},
            {"action": "query", "list": "search", "srsearch": self.q(), "srlimit": 20, "format": "json"},
            {"action": "parse", "page": r.choice(pages), "prop": "text|links|categories", "format": "json"},
            {"action": "query", "list": "allpages", "apfrom": d.words(r, "en", 1).title(), "aplimit": 50, "format": "json"},
            {"action": "query", "meta": "siteinfo", "siprop": "general|namespaces|statistics", "format": "json"}]))

    # -- Nextcloud -------------------------------------------------------------

    def cloud_web(self):
        r = self.rng
        a = self.account("cloud")
        page = self.get("cloud", "login", "/login")
        rt = tok(r'data-requesttoken="([^"]+)"', self.text(page))
        if not a or not rt:
            return
        pws = [d.wrong_password(r, a["password"])] if self.kind == "fumbler" else []
        pws.append(a["password"])
        for pw in pws:
            self.pause()
            res = self.req("cloud", "login", "POST", "/login", data={
                "user": a["username"], "password": pw, "timezone": r.choice(["Europe/Prague", "Europe/Berlin", "Asia/Tokyo", "America/Mexico_City"]),
                "timezone_offset": str(r.choice([1, 9, -6])), "requesttoken": rt})
            rt = tok(r'data-requesttoken="([^"]+)"', self.text(res)) or rt
        h = {"requesttoken": rt, "OCS-APIRequest": "true", "Accept": "application/json"}
        for path in r.sample(["/apps/files/", "/apps/dashboard/", "/settings/user", "/apps/activity/"], 2):
            p = self.get("cloud", "browse", path)
            rt = tok(r'data-requesttoken="([^"]+)"', self.text(p)) or rt
            h["requesttoken"] = rt
            self.get("cloud", "ocs", "/ocs/v2.php/apps/notifications/api/v2/notifications", headers=h)
            self.pause()
        self.get("cloud", "ocs", "/ocs/v2.php/core/autocomplete/get", params={"search": self.q(), "itemType": "files", "shareTypes[]": ["0", "1"], "limit": "10"}, headers=h)
        self.get("cloud", "login", "/logout", params={"requesttoken": rt})

    def cloud_dav(self):
        r = self.rng
        a = self.account("cloud")
        if not a:
            return
        auth = (a["username"], a["password"])
        dav = f"/remote.php/dav/files/{a['username']}"
        propfind = ('<?xml version="1.0"?>\n<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns">'
                    '<d:prop><d:getlastmodified/><d:getcontentlength/><d:getcontenttype/><oc:permissions/><d:resourcetype/>'
                    '<d:getetag/><oc:fileid/><oc:size/><nc:has-preview/><oc:favorite/></d:prop></d:propfind>')
        self.req("cloud", "dav", "PROPFIND", dav + "/", auth=auth, data=propfind, headers={"Depth": "1", "Content-Type": "application/xml; charset=utf-8"})
        folder = r.choice(["Projects", "Receipts", "Photos", "Notes", "Uploads", "Reisen"])
        if r.random() < 0.3:
            self.req("cloud", "dav", "MKCOL", f"{dav}/{folder}", auth=auth)
        name, data, ctype = d.a_file(r)
        target = f"{dav}/{folder}/{requests.utils.quote(name)}"
        put = self.req("cloud", "upload", "PUT", target, auth=auth, data=data, headers={"Content-Type": ctype, "X-OC-Mtime": str(int(time.time()) - r.randint(0, 9_000_000))})
        if put is not None and put.status_code in (201, 204):
            self.req("cloud", "dav", "GET", target, auth=auth)
            c = r.random()
            if c < 0.3:
                self.req("cloud", "dav", "MOVE", target, auth=auth, headers={
                    "Destination": f"http://cloud.lab.test{dav}/{folder}/{requests.utils.quote('renamed ' + name)}", "Overwrite": "T"})
            elif c < 0.5:
                self.req("cloud", "dav", "PROPPATCH", target, auth=auth, headers={"Content-Type": "application/xml"},
                         data='<?xml version="1.0"?><d:propertyupdate xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:set><d:prop><oc:favorite>1</oc:favorite></d:prop></d:set></d:propertyupdate>')
            elif c < 0.8:
                self.req("cloud", "dav", "DELETE", target, auth=auth)
        if r.random() < 0.3:
            h = {"OCS-APIRequest": "true"}
            self.get("cloud", "ocs", "/ocs/v2.php/cloud/user", params={"format": "json"}, auth=auth, headers=h)
            s = self.req("cloud", "ocs", "POST", "/ocs/v2.php/apps/files_sharing/api/v1/shares", params={"format": "json"}, auth=auth, headers=h,
                         data={"path": f"/{folder}", "shareType": "3", "permissions": "1", "note": d.sentence(r, self.lang)})
            if s is not None and s.ok and r.random() < 0.7:
                try:
                    sid = s.json()["ocs"]["data"]["id"]
                    self.req("cloud", "ocs", "DELETE", f"/ocs/v2.php/apps/files_sharing/api/v1/shares/{sid}", auth=auth, headers=h)
                except (ValueError, KeyError, TypeError):
                    pass

    # -- File storage ------------------------------------------------------------

    def put_local_files(self, n):
        for _ in range(n):
            name, data, _ = d.a_file(self.rng)
            with open(os.path.join(self.local, name), "wb") as f:
                f.write(data)

    def rclone(self):
        """A sync client: copies a local folder to WebDAV or S3, then keeps it
        in step (sync, check, listings, downloads, renames, deletes)."""
        r = self.rng
        s = self.acc.get("sync")
        if not s:
            return
        if self.local is None:
            self.local = tempfile.mkdtemp(prefix="lab-sync-")
            self.put_local_files(r.randint(2, 8))
        remote = r.choice(rclone_lab.REMOTES)
        top = r.choice(s["buckets"]) if remote == "s3" else "sync"
        dest = f"{remote}:{top}/{self.syncdir}"
        os.makedirs(self.local + ".rc", exist_ok=True)
        env = rclone_lab.environment(s, self.local + ".rc")

        def rc(action, *args):
            if time.time() > self.deadline:
                raise TimeoutError
            st, out = rclone_lab.run(args, env, bind=self.ip)
            self.stats.add(remote, f"rclone:{action}", f"rc{st}")
            return st, out

        if dest not in self.synced:
            if rc("copy", "copy", self.local, dest)[0] == 0:
                self.synced.add(dest)
            return
        c = r.random()
        if c < 0.35:
            # Local changes, then a one-way sync (uploads, deletes on the remote).
            files = os.listdir(self.local)
            if files and r.random() < 0.4:
                os.remove(os.path.join(self.local, r.choice(files)))
            self.put_local_files(r.randint(0, 3))
            rc("sync", "sync", self.local, dest, *r.choice([[], ["--checksum"], ["--size-only"], ["--dry-run"]]))
        elif c < 0.55:
            rc("list", r.choice(["lsjson", "lsf", "lsl", "size"]), dest, *(["--recursive"] if r.random() < 0.4 else []))
        elif c < 0.7:
            rc("check", "check", self.local, dest, *r.choice([[], ["--one-way"], ["--size-only"]]))
        elif c < 0.82:
            st, out = rc("list", "lsf", dest)
            names = [n for n in out.splitlines() if n and not n.endswith("/")]
            if names:
                rc("download", "copyto", f"{dest}/{r.choice(names)}", os.path.join(self.local + ".rc", "download"))
        elif c < 0.92:
            st, out = rc("list", "lsf", dest)
            names = [n for n in out.splitlines() if n and not n.endswith("/")]
            if names:
                n = r.choice(names)
                rc("move", "moveto", f"{dest}/{n}", f"{dest}/archive/{n}")
                # The local copy follows, so the next sync does not upload it again.
                if os.path.exists(os.path.join(self.local, n)):
                    os.makedirs(os.path.join(self.local, "archive"), exist_ok=True)
                    os.replace(os.path.join(self.local, n), os.path.join(self.local, "archive", n))
        else:
            rc("list", "lsd", f"{remote}:" if remote == "s3" else f"{remote}:{top}")

    def dufs_web(self):
        """dufs: a browser or curl user; anonymous reads, the sync account writes."""
        r = self.rng
        s = self.acc.get("sync") or {}
        folders = d.STORAGE_FOLDERS
        folder = requests.utils.quote(r.choice(folders))
        self.get("dufs", "browse", "/")
        self.get("dufs", "browse", f"/{folder}/", params=r.choice([None, {"json": ""}, {"simple": ""}, {"sort": "mtime", "order": "desc"}]))
        if r.random() < 0.3:
            self.get("dufs", "search", "/", params={"q": self.q()})
        if not s or self.kind in ("reader", "crawler") or r.random() < 0.3:
            return
        auth = (s["user"], s["password"])
        if self.kind == "fumbler" and r.random() < 0.3:
            auth = (s["user"], d.wrong_password(r, s["password"]))
        name, data, ctype = d.a_file(r)
        target = f"/{folder}/{requests.utils.quote(name)}"
        put = self.req("dufs", "upload", "PUT", target, auth=auth, data=data, headers={"Content-Type": ctype})
        if put is None or put.status_code not in (200, 201, 204):
            return
        c = r.random()
        if c < 0.2:
            self.get("dufs", "hash", target, params={"hash": ""}, auth=auth)
        elif c < 0.35:
            self.get("dufs", "download", target, headers={"Range": f"bytes=0-{r.randint(10, 1000)}"})
        elif c < 0.55:
            self.req("dufs", "dav", "MOVE", target, auth=auth, headers={
                "Destination": f"http://dufs.lab.test/{folder}/{requests.utils.quote('old ' + name)}"})
        elif c < 0.8:
            self.req("dufs", "dav", "DELETE", target, auth=auth)
        elif c < 0.9:
            self.get("dufs", "zip", f"/{folder}", params={"zip": ""}, auth=auth)
        else:
            sub = f"/{folder}/{d.ascii_slug(d.words(r, 'en', 1))}-{r.randint(1, 99)}/"
            self.req("dufs", "dav", "MKCOL", sub, auth=auth)

    def files_web(self):
        """File Browser's single-page app, as its API calls (token in X-Auth)."""
        r = self.rng
        a = self.account("files")
        if not a:
            return
        self.get("files", "browse", "/login")
        pw = a["password"]
        if self.kind == "fumbler" and r.random() < 0.4:
            self.req("files", "login", "POST", "/api/login", json={"username": a["username"], "password": d.wrong_password(r, pw), "recaptcha": ""})
            self.pause()
        res = self.req("files", "login", "POST", "/api/login", json={"username": a["username"], "password": pw, "recaptcha": ""})
        if res is None or not res.ok:
            return
        h = {"X-Auth": res.text.strip(), "Accept": "application/json"}
        folders = d.STORAGE_FOLDERS
        self.get("files", "api", "/api/resources/", headers=h)
        self.get("files", "api", "/api/usage/", headers=h)
        folder = requests.utils.quote(r.choice(folders[:5]))
        lst = self.get("files", "api", f"/api/resources/{folder}/", headers=h)
        if r.random() < 0.3:
            self.get("files", "search", f"/api/search/{folder}/", params={"query": self.q()}, headers=h)
        for _ in range(r.randint(0, 2)):
            name, data, ctype = d.a_file(r)
            target = f"{folder}/{requests.utils.quote(name)}"
            up = self.req("files", "upload", "POST", f"/api/resources/{target}", params={"override": "false"},
                          headers=dict(h, **{"Content-Type": ctype}), data=data)
            if up is None or not up.ok:
                continue
            c = r.random()
            if c < 0.25:
                self.req("files", "api", "PATCH", f"/api/resources/{target}", headers=h, params={
                    "action": "rename", "destination": f"/{folder}/{requests.utils.quote(r.choice(['final ', 'v2-', 'copy of ']) + name)}",
                    "override": "false", "rename": "false"})
            elif c < 0.4:
                self.req("files", "api", "PATCH", f"/api/resources/{target}", headers=h, params={
                    "action": "copy", "destination": f"/{requests.utils.quote(r.choice(folders[:5]))}/{requests.utils.quote(name)}",
                    "override": "false", "rename": "true"})
            elif c < 0.55:
                self.get("files", "api", f"/api/resources/{target}", params={"checksum": r.choice(["md5", "sha1", "sha256"])}, headers=h)
            elif c < 0.7:
                self.get("files", "download", f"/api/raw/{target}", params={"auth": h["X-Auth"]})
            elif c < 0.8:
                self.req("files", "share", "POST", f"/api/share/{target}", headers=h, json={"password": "", "expires": str(r.choice([1, 7, 30])), "unit": r.choice(["hours", "days"])})
            else:
                self.req("files", "api", "DELETE", f"/api/resources/{target}", headers=h)
        if lst is not None and lst.ok and r.random() < 0.3:
            try:
                items = [i for i in lst.json().get("items", []) if not i.get("isDir")]
            except ValueError:
                items = []
            if items:
                self.get("files", "download", f"/api/raw/{folder}/{requests.utils.quote(r.choice(items)['name'])}", params={"auth": h["X-Auth"], "inline": "true"})
        if r.random() < 0.2:
            self.get("files", "api", "/api/shares", headers=h)

    def dav_client(self):
        """A desktop WebDAV client on dav.lab.test: PROPFIND, PUT, COPY, MOVE, LOCK."""
        r = self.rng
        s = self.acc.get("sync")
        if not s:
            return
        auth = (s["user"], s["password"])
        ua = {"User-Agent": self.ua if self.kind == "sync" else r.choice(DAV_CLIENTS)}
        folder = requests.utils.quote(r.choice(d.STORAGE_FOLDERS))
        body = r.choice([
            '<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>',
            '<?xml version="1.0" encoding="utf-8" ?><D:propfind xmlns:D="DAV:"><D:prop><D:getlastmodified/><D:getcontentlength/>'
            '<D:resourcetype/><D:getetag/><D:getcontenttype/></D:prop></D:propfind>',
            "",
        ])
        hdr = dict(ua, Depth=r.choice(["0", "1", "1"]))
        if body:
            hdr["Content-Type"] = "application/xml; charset=utf-8"
        self.req("dav", "dav", "OPTIONS", "/", auth=auth, headers=ua)
        self.req("dav", "dav", "PROPFIND", f"/{folder}/", auth=auth, headers=hdr, data=body)
        name, data, ctype = d.a_file(r)
        target = f"/{folder}/{requests.utils.quote(name)}"
        token = None
        if "Microsoft" in ua["User-Agent"] or r.random() < 0.2:
            lk = self.req("dav", "dav", "LOCK", target, auth=auth, headers=dict(ua, Timeout="Second-3600", **{"Content-Type": "application/xml"}),
                          data='<?xml version="1.0" encoding="utf-8" ?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
                               f'<D:locktype><D:write/></D:locktype><D:owner><D:href>{s["user"]}</D:href></D:owner></D:lockinfo>')
            if lk is not None and lk.ok:
                token = lk.headers.get("Lock-Token")
        put_h = dict(ua, **{"Content-Type": ctype})
        if token:
            put_h["If"] = f"({token})"
        put = self.req("dav", "upload", "PUT", target, auth=auth, data=data, headers=put_h)
        if token:
            self.req("dav", "dav", "UNLOCK", target, auth=auth, headers=dict(ua, **{"Lock-Token": token}))
        if put is None or put.status_code not in (200, 201, 204):
            return
        self.req("dav", "dav", "HEAD", target, auth=auth, headers=ua)
        c = r.random()
        dest = f"http://dav.lab.test/{folder}/{requests.utils.quote(r.choice(['Copy of ', 'backup-', '']) + name)}"
        if c < 0.25:
            self.req("dav", "dav", "COPY", target, auth=auth, headers=dict(ua, Destination=dest, Overwrite="F"))
        elif c < 0.5:
            self.req("dav", "dav", "MOVE", target, auth=auth, headers=dict(ua, Destination=dest, Overwrite="T"))
        elif c < 0.75:
            self.req("dav", "dav", "DELETE", target, auth=auth, headers=ua)
        else:
            self.req("dav", "download", "GET", target, auth=auth, headers=ua)

    def filer_api(self):
        """SeaweedFS filer HTTP API: JSON listings, multipart uploads, metadata, renames."""
        r = self.rng
        folders = d.STORAGE_FOLDERS
        folder = "/shared/" + requests.utils.quote(r.choice(folders[:5])) + "/"
        js = {"Accept": "application/json"}
        self.get("filer", "list", folder, headers=js, params=r.choice([{"pretty": "y"}, {"limit": "50"}, None]))
        name, data, ctype = d.a_file(r)
        up = self.req("filer", "upload", "POST", folder, files={"file": (name, data, ctype)})
        if up is None or not up.ok:
            return
        target = folder + requests.utils.quote(name)
        c = r.random()
        if c < 0.25:
            self.get("filer", "meta", target, params={"metadata": "true", "pretty": "yes"}, headers=js)
        elif c < 0.5:
            self.get("filer", "download", target)
        elif c < 0.7:
            self.req("filer", "move", "POST", folder + requests.utils.quote("renamed-" + name), params={"mv.from": folder + name})
        else:
            self.req("filer", "delete", "DELETE", target)

    def cleanup(self):
        if self.local:
            shutil.rmtree(self.local, ignore_errors=True)
            shutil.rmtree(self.local + ".rc", ignore_errors=True)

    # -- Vikunja ---------------------------------------------------------------

    def todo(self):
        r = self.rng
        a = self.account("todo")
        api = "/api/v1"
        if self.kind in ("reader", "mobile", "member", "fumbler"):
            self.get("todo", "browse", "/")
            self.get("todo", "asset", r.choice(["/favicon.ico", "/manifest.webmanifest", "/sw.js"]))
        self.get("todo", "api", f"{api}/info")
        if self.kind == "fumbler" or r.random() < 0.05:
            self.req("todo", "login", "POST", f"{api}/login", json={"username": a["username"] if a else d.username(r), "password": d.password(r), "long_token": False})
        if r.random() < 0.03:
            u = d.username(r)
            self.req("todo", "register", "POST", f"{api}/register", json={"username": u, "email": d.email(r, u), "password": d.password(r)})
        if not a:
            return
        res = self.req("todo", "login", "POST", f"{api}/login", json={"username": a["username"], "password": a["password"], "long_token": r.random() < 0.5})
        if res is None or not res.ok:
            return
        h = {"Authorization": f"Bearer {res.json()['token']}"}
        self.get("todo", "api", f"{api}/user", headers=h)
        self.get("todo", "api", f"{api}/projects", params={"page": 1, "per_page": r.choice([25, 50]), "is_archived": "false"}, headers=h)
        self.get("todo", "search", f"{api}/tasks/all", headers=h, params={
            "sort_by[]": ["due_date", "id"], "order_by[]": ["asc", "desc"], "filter": r.choice(["done = false", "done = false && priority >= 2", f"due_date < 2027-0{r.randint(1, 9)}-01"]),
            "filter_include_nulls": "false", "s": r.choice(["", self.q()]), "page": 1})
        projects = a.get("projects") or []
        if not projects:
            return
        pid = r.choice(projects)
        t = self.req("todo", "api_write", "PUT", f"{api}/projects/{pid}/tasks", headers=h, json={
            "title": d.sentence(r, self.lang)[:120], "description": f"<p>{d.paragraph(r, self.lang)}</p>",
            "priority": r.randint(0, 4), "due_date": f"2027-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}T{r.randint(0, 23):02d}:00:00Z",
            "labels": [], "repeat_after": r.choice([0, 0, 86400, 604800])})
        if t is None or not t.ok:
            return
        tid = t.json()["id"]
        self.pause()
        self.req("todo", "api_write", "POST", f"{api}/tasks/{tid}", headers=h, json={**t.json(), "done": r.random() < 0.6, "percent_done": r.choice([0, 0.25, 0.5, 1])})
        if r.random() < 0.4:
            self.req("todo", "api_write", "PUT", f"{api}/tasks/{tid}/comments", headers=h, json={"comment": f"<p>{d.paragraph(r, self.lang, 2)}</p>"})
        if r.random() < 0.3:
            name, data, ctype = d.a_file(r)
            self.req("todo", "upload", "PUT", f"{api}/tasks/{tid}/attachments", headers=h, files={"files": (name, data, ctype)})
        if r.random() < 0.4:
            self.req("todo", "api_write", "DELETE", f"{api}/tasks/{tid}", headers=h)

    # -- Shop API: PostgREST and Hasura ------------------------------------------

    def rest(self):
        r = self.rng
        h = {"Accept": "application/json"}
        for _ in range(r.randint(1, 4)):
            params = r.choice([
                {"select": "id,name,price", "category_id": f"eq.{r.randint(1, 10)}", "order": r.choice(["price.desc", "name.asc", "created_at.desc.nullslast"]), "limit": r.choice([10, 20, 50]), "offset": r.choice([0, 20, 40])},
                {"name": f"ilike.*{d.words(r, 'en', 1)}*", "price": f"lt.{r.randint(10, 400)}"},
                {"tags": f"cs.{{{r.choice(['eco', 'sale', 'gift', 'new'])}}}", "select": "id,name,tags"},
                {"attributes->>colour": f"eq.{r.choice(['red', 'blue', 'green', 'black'])}", "select": "id,name,attributes->dimensions"},
                {"select": "*,category:categories(name),reviews(rating,body)", "id": f"eq.{r.randint(1, 500)}"},
                {"or": f"(stock.eq.0,price.gt.{r.randint(100, 400)})", "select": "id,name,stock,price"},
            ])
            self.get("rest", "query", "/products", params=params, headers=h)
            self.pause(0.5)
        c = r.random()
        if c < 0.3:
            self.get("rest", "query", "/customers", params={"country": f"in.({','.join(r.sample(['CZ', 'SK', 'DE', 'JP', 'BR', 'US'], 2))})", "select": "name,orders(id,status,created_at)", "limit": 10}, headers=h)
        elif c < 0.5:
            self.get("rest", "query", "/orders", params={"select": "*,order_items(quantity,products(name,price))", "status": f"eq.{r.choice(['new', 'paid', 'shipped'])}", "limit": 5}, headers=h)
        elif c < 0.6:
            self.req("rest", "query", "HEAD", "/products", headers={**h, "Prefer": "count=exact", "Range-Unit": "items", "Range": "0-24"})
        elif c < 0.8:
            o = self.req("rest", "write", "POST", "/orders", headers={**h, "Prefer": "return=representation"},
                         json={"customer_id": r.randint(1, 300), "note": r.choice([None, d.sentence(r, self.lang)])})
            if o is not None and o.status_code == 201:
                oid = o.json()[0]["id"]
                self.req("rest", "write", "POST", "/order_items", headers=h, json=[
                    {"order_id": oid, "product_id": r.randint(1, 500), "quantity": r.randint(1, 3)} for _ in range(r.randint(1, 4))])
                self.req("rest", "write", "PATCH", "/orders", params={"id": f"eq.{oid}"}, headers=h, json={"status": "paid"})
                if r.random() < 0.3:
                    self.req("rest", "write", "DELETE", "/orders", params={"id": f"eq.{oid}"}, headers=h)
        else:
            rv = self.req("rest", "write", "POST", "/reviews", headers={**h, "Prefer": "return=representation"}, json={
                "product_id": r.randint(1, 500), "author": d.username(r), "rating": r.randint(1, 5), "body": d.paragraph(r, self.lang, 2)})
            if rv is not None and rv.status_code == 201 and r.random() < 0.2:
                self.req("rest", "write", "DELETE", "/reviews", params={"id": f"eq.{rv.json()[0]['id']}"}, headers=h)

    GQL = [
        ("Products", "query Products($q: String!, $limit: Int!) { products(where: {name: {_ilike: $q}}, limit: $limit, order_by: {price: asc}) { id name price stock category { name } } }",
         lambda r: {"q": f"%{d.words(r, 'en', 1)}%", "limit": r.choice([5, 10, 25])}),
        ("Product", "query Product($id: Int!) { products_by_pk(id: $id) { id name description price attributes tags reviews(order_by: {created_at: desc}, limit: 5) { author rating body } } }",
         lambda r: {"id": r.randint(1, 500)}),
        ("Categories", "{ categories { id name slug products_aggregate { aggregate { count avg { price } } } } }", lambda r: {}),
        ("TopRated", "query TopRated($min: Int!) { reviews(where: {rating: {_gte: $min}}, limit: 20) { rating product { name price } } }",
         lambda r: {"min": r.randint(3, 5)}),
    ]
    GQL_ADMIN = [
        ("CustomerOrders", "query CustomerOrders($c: Int!) { customers_by_pk(id: $c) { name country orders(order_by: {created_at: desc}) { id status items { quantity product { name } } } } }",
         lambda r: {"c": r.randint(1, 300)}),
        ("AddReview", "mutation AddReview($p: Int!, $a: String!, $r: Int!, $b: String!) { insert_reviews_one(object: {product_id: $p, author: $a, rating: $r, body: $b}) { id } }",
         lambda r: {"p": r.randint(1, 500), "a": d.username(r), "r": r.randint(1, 5), "b": d.paragraph(r, "en", 1)}),
        ("SetStatus", "mutation SetStatus($id: Int!, $s: String!) { update_orders_by_pk(pk_columns: {id: $id}, _set: {status: $s}) { id status } }",
         lambda r: {"id": r.randint(1, 1000), "s": r.choice(["paid", "shipped", "delivered"])}),
    ]
    INTROSPECTION = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { kind name fields(includeDeprecated: true) { name args { name type { kind name ofType { kind name } } } type { kind name ofType { kind name } } } } } }"

    def graphql(self):
        r = self.rng
        admin = self.kind in ("api", "admin") and r.random() < 0.6
        h = {"Content-Type": "application/json", "Accept": "application/json"}
        if admin:
            h["x-hasura-admin-secret"] = self.acc.get("hasura_secret", "")
        ops = self.GQL + (self.GQL_ADMIN if admin else [])
        for _ in range(r.randint(1, 4)):
            name, query, var = r.choice(ops)
            body = {"query": query, "variables": var(r)}
            if r.random() < 0.7:
                body["operationName"] = name if not query.startswith("{") else None
            self.req("graphql", "query", "POST", "/v1/graphql", headers=h, data=json.dumps(body))
            self.pause(0.5)
        if r.random() < 0.05:
            self.req("graphql", "introspection", "POST", "/v1/graphql", headers=h, json={"query": self.INTROSPECTION, "operationName": "IntrospectionQuery"})
        if r.random() < 0.05:
            self.get("graphql", "health", "/healthz")

    # -- Static site -----------------------------------------------------------

    def www(self):
        r = self.rng
        if self.kind == "crawler":
            self.get("www", "crawl", "/robots.txt")
            sm = self.get("www", "crawl", "/sitemap.xml")
            urls = re.findall(r"<loc>http://www\.lab\.test(/[^<]*)</loc>", self.text(sm))
            for u in r.sample(urls, min(len(urls), r.randint(5, 25))):
                self.req("www", "crawl", r.choice(["GET", "GET", "GET", "HEAD"]), u)
                self.pause(0.3)
            return
        page = self.get("www", "browse", r.choice(["/", "/", "/notes/", "/docs/", "/about.html"]))
        etag = page.headers.get("ETag") if page is not None else None
        for _ in range(r.randint(1, 6)):
            c = r.random()
            if c < 0.45:
                self.get("www", "browse", f"/notes/{r.randint(1, 40)}.html")
            elif c < 0.6:
                self.get("www", "asset", r.choice(["/css/site.css?v=3", "/js/site.js?v=3", f"/img/{r.randint(1, 12)}.svg", "/favicon.ico"]),
                         headers={"Accept": "*/*", "Referer": "http://www.lab.test/"})
            elif c < 0.7 and etag:
                self.get("www", "revalidate", "/", headers={"If-None-Match": etag, "If-Modified-Since": "Mon, 07 Dec 2026 10:00:00 GMT"})
            elif c < 0.78:
                self.get("www", "download", f"/files/guide-{r.randint(1, 5)}.pdf", headers={"Range": r.choice(["bytes=0-1023", "bytes=1024-", "bytes=0-"])})
            elif c < 0.9:
                self.get("www", "search", "/search", params={"q": self.q(), "lang": self.lang})
            else:
                self.get("www", "browse", r.choice(["/notes/999.html", "/old-page.php", "/docs/missing/", "/Notes/1.HTML", "/notes/1.html#install"]))
            self.pause()

    # -- run ---------------------------------------------------------------------

    def plan(self):
        """(weight, function) pairs for this persona's kind."""
        k = self.kind
        if k == "sync":
            return [(6, self.rclone), (2, self.dav_client), (1, self.dufs_web)]
        if k == "api":
            return [(3, self.rest), (3, self.graphql), (2, self.gitea_api), (2, self.wp_api), (2, self.cloud_dav), (2, self.todo), (1, self.wiki_api),
                    (2, self.filer_api), (1, self.dav_client), (1, self.dufs_web)]
        if k == "crawler":
            return [(4, self.www), (2, self.wp), (2, self.wiki), (1, self.gitea), (1, self.dufs_web)]
        if k == "admin":
            return [(3, self.wp_login), (2, self.gitea_login), (2, self.cloud_web), (1, self.wiki_edit_random), (1, self.graphql), (1, self.wp_api), (1, self.files_web)]
        if k == "member":
            return [(3, self.wp), (2, self.wiki), (2, self.gitea), (2, self.cloud_web), (2, self.cloud_dav), (3, self.todo), (1, self.www), (1, self.rest),
                    (2, self.files_web), (1, self.dufs_web)]
        if k == "fumbler":
            return [(2, self.wp), (2, self.wiki), (2, self.gitea), (1, self.cloud_web), (2, self.todo), (2, self.www), (1, self.files_web), (1, self.dufs_web)]
        if k == "mobile":
            return [(3, self.wp), (2, self.wiki), (2, self.www), (2, self.todo), (1, self.cloud_dav), (1, self.graphql), (1, self.files_web)]
        return [(4, self.wp), (3, self.wiki), (2, self.www), (2, self.gitea), (1, self.rest), (1, self.graphql), (1, self.dufs_web)]

    def wiki_edit_random(self):
        self.wiki_edit(self.rng.choice(self.acc.get("wiki", {}).get("pages") or ["Sandbox"]))

    def run(self, lifetime):
        end = min(self.deadline, time.time() + lifetime)
        plan = self.plan()
        try:
            self._run(end, plan)
        finally:
            self.cleanup()

    def _run(self, end, plan):
        while time.time() < end:
            fn = self.rng.choices([f for _, f in plan], [w for w, _ in plan])[0]
            try:
                fn()
            except TimeoutError:
                return
            except Exception as e:  # a broken flow must not stop the persona
                self.stats.add("driver", f"{fn.__name__}:{type(e).__name__}", "error")
            self.pause(2)


def worker(slot, seed, accounts, stats, deadline):
    rng = random.Random(seed * 1000 + slot)
    n = 0
    while time.time() < deadline:
        p = Persona(slot * 100_000 + n, random.Random(rng.getrandbits(64)), accounts, stats, deadline)
        p.run(rng.uniform(60, 900))
        n += 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--accounts", required=True)
    ap.add_argument("--duration", type=int, required=True, help="seconds")
    ap.add_argument("--personas", type=int, default=40, help="concurrent personas")
    ap.add_argument("--stats", default="persona-stats.json")
    ap.add_argument("--seed", type=int, default=int(time.time()))
    a = ap.parse_args()
    with open(a.accounts) as f:
        accounts = json.load(f)
    start = time.time()
    deadline = start + a.duration
    stats = Stats(start)
    extra = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start)), "duration_s": a.duration,
             "personas": a.personas, "seed": a.seed}
    threads = [threading.Thread(target=worker, args=(i, a.seed, accounts, stats, deadline), daemon=True) for i in range(a.personas)]
    for t in threads:
        t.start()
        time.sleep(0.2)
    while any(t.is_alive() for t in threads) and time.time() < deadline + 60:
        time.sleep(10)
        stats.dump(a.stats, extra)
    extra["ended"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stats.dump(a.stats, extra)
    print(f"lab_traffic: {sum(stats.total.values())} requests, {len(stats.clients)} distinct clients", flush=True)


if __name__ == "__main__":
    main()
