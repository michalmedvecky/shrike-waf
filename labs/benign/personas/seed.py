#!/usr/bin/env python3
"""Seeds the lab's applications with synthetic accounts and content.

Runs once on the lab server, after `setup` started the applications and
before the Shrike module is enabled, so that seeding is not recorded.
Writes the accounts the personas use to the file given with --out (mode
0600). Every value is generated.

Usage: seed.py --env /srv/lab/.env --out /srv/lab/accounts.json [--users N]
"""

import argparse
import base64
import json
import os
import sys
import tempfile
import time

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labdata as d  # noqa: E402
import rclone_lab  # noqa: E402

rng = d.make_rng(20261209)
problems = []


def log(msg):
    print(f"seed: {msg}", flush=True)


def check(resp, what, ok=(200, 201, 204)):
    if resp.status_code not in ok:
        problems.append(f"{what}: HTTP {resp.status_code} {resp.text[:200]!r}")
        log(f"WARN {what}: HTTP {resp.status_code} {resp.text[:200]!r}")
        return False
    return True


def read_env(path):
    env = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k] = v
    return env


def session():
    s = requests.Session()
    s.headers["User-Agent"] = "lab-seed/1.0"
    return s


# --- WordPress ---------------------------------------------------------------

def seed_wordpress(env, accounts):
    base = "http://wp.lab.test"
    s = session()
    s.auth = ("labadmin", env["WP_ADMIN_APP_PASSWORD"])
    users = []
    for a in accounts:
        r = s.post(f"{base}/wp-json/wp/v2/users", json={
            "username": a["username"], "email": a["email"], "password": a["password"],
            "name": a["name"], "roles": [rng.choice(["author", "author", "editor", "contributor", "subscriber"])],
        })
        if not check(r, f"wp user {a['username']}"):
            continue
        uid = r.json()["id"]
        r = s.post(f"{base}/wp-json/wp/v2/users/{uid}/application-passwords", json={"name": "lab-persona"})
        app = r.json().get("password") if check(r, "wp app password") else None
        users.append({"username": a["username"], "password": a["password"], "id": uid,
                      "app_password": app})
    cats = []
    for c in ["Garden", "Kitchen", "Travel", "Bicycles", "Books", "Notes", "Zahrada", "Küche"]:
        r = s.post(f"{base}/wp-json/wp/v2/categories", json={"name": c})
        if check(r, f"wp category {c}"):
            cats.append(r.json()["id"])
    posts = []
    for i in range(60):
        lang = rng.choice(["en", "en", "en", "cs", "de", "es", "ja"])
        content = "".join(f"<p>{d.paragraph(rng, lang)}</p>\n" for _ in range(rng.randint(2, 6)))
        r = s.post(f"{base}/wp-json/wp/v2/posts", json={
            "title": d.words(rng, lang, rng.randint(2, 6)).title(), "content": content,
            "status": "publish", "categories": rng.sample(cats, min(len(cats), rng.randint(1, 2))),
            "author": rng.choice(users)["id"] if users else 1, "comment_status": "open",
        })
        if check(r, "wp post"):
            posts.append(r.json()["id"])
    for t in ["About", "Contact", "Privacy", "Recipes", "Archive"]:
        check(s.post(f"{base}/wp-json/wp/v2/pages", json={"title": t, "content": f"<p>{d.paragraph(rng)}</p>", "status": "publish"}), f"wp page {t}")
    for _ in range(120):
        check(s.post(f"{base}/wp-json/wp/v2/comments", json={
            "post": rng.choice(posts), "content": d.paragraph(rng, rng.choice(["en", "cs", "de"]), 2),
            "author_name": d.name(rng), "author_email": d.email(rng), "status": "approve",
        }), "wp comment")
    log(f"wordpress: {len(users)} users, {len(posts)} posts")
    return {"users": users, "posts": posts, "categories": cats}


# --- Gitea -------------------------------------------------------------------

def seed_gitea(env, accounts):
    base = "http://git.lab.test/api/v1"
    s = session()
    s.auth = ("labadmin", env["ADMIN_PASSWORD"])
    users, repos = [], []
    for a in accounts:
        r = s.post(f"{base}/admin/users", json={
            "username": a["username"], "email": a["email"], "password": a["password"],
            "full_name": a["name"], "must_change_password": False,
        })
        if not check(r, f"gitea user {a['username']}"):
            continue
        r = requests.post(f"{base}/users/{a['username']}/tokens", auth=(a["username"], a["password"]),
                          json={"name": "lab-persona", "scopes": ["all"]})
        token = r.json().get("sha1") if check(r, "gitea token") else None
        users.append({"username": a["username"], "password": a["password"], "token": token})
        if not token:
            continue
        us = session()
        us.headers["Authorization"] = f"token {token}"
        for _ in range(rng.randint(1, 3)):
            repo = d.ascii_slug(d.words(rng, "en", rng.randint(1, 3)))[:40] + f"-{rng.randint(1, 99)}"
            r = us.post(f"{base}/user/repos", json={
                "name": repo, "description": d.sentence(rng), "auto_init": True,
                "readme": "Default", "license": rng.choice(["MIT", "Apache-2.0", "GPL-3.0-or-later", ""]),
                "gitignores": rng.choice(["", "Python", "Go", "Node"]), "default_branch": "main",
            })
            if not check(r, f"gitea repo {repo}"):
                continue
            repos.append([a["username"], repo])
            for _ in range(rng.randint(1, 4)):
                fname, data, _ = d.a_file(rng)
                check(us.post(f"{base}/repos/{a['username']}/{repo}/contents/{rng.choice(['', 'docs/', 'src/'])}{fname}",
                              json={"content": base64.b64encode(data).decode(), "message": d.sentence(rng)}), "gitea file")
            for _ in range(rng.randint(0, 5)):
                r = us.post(f"{base}/repos/{a['username']}/{repo}/issues",
                            json={"title": d.sentence(rng)[:80], "body": d.markdown(rng)})
                check(r, "gitea issue")
    log(f"gitea: {len(users)} users, {len(repos)} repos")
    return {"users": users, "repos": repos}


# --- MediaWiki -----------------------------------------------------------------

def mw_login(base, user, password):
    s = session()
    tok = s.get(f"{base}/api.php", params={"action": "query", "meta": "tokens", "type": "login", "format": "json"}).json()
    r = s.post(f"{base}/api.php", data={
        "action": "clientlogin", "username": user, "password": password,
        "logintoken": tok["query"]["tokens"]["logintoken"], "loginreturnurl": "http://wiki.lab.test/", "format": "json",
    }).json()
    if r.get("clientlogin", {}).get("status") != "PASS":
        problems.append(f"wiki login {user}: {r}")
        return None
    return s


def seed_wiki(env, accounts):
    base = "http://wiki.lab.test"
    users = []
    for a in accounts:
        s = session()
        tok = s.get(f"{base}/api.php", params={"action": "query", "meta": "tokens", "type": "createaccount", "format": "json"}).json()
        wname = a["username"][:1].upper() + a["username"][1:]
        r = s.post(f"{base}/api.php", data={
            "action": "createaccount", "username": wname, "password": a["password"], "retype": a["password"],
            "email": a["email"], "realname": a["name"], "createtoken": tok["query"]["tokens"]["createaccounttoken"],
            "createreturnurl": "http://wiki.lab.test/", "format": "json",
        }).json()
        if r.get("createaccount", {}).get("status") == "PASS":
            users.append({"username": wname, "password": a["password"]})
        else:
            problems.append(f"wiki account {wname}: {r}")
    s = mw_login(base, "Labadmin", env["ADMIN_PASSWORD"])
    pages = []
    if s:
        csrf = s.get(f"{base}/api.php", params={"action": "query", "meta": "tokens", "format": "json"}).json()["query"]["tokens"]["csrftoken"]
        for i in range(80):
            lang = rng.choice(["en", "en", "en", "cs", "de", "es", "ja", "uk"])
            title = d.words(rng, lang, rng.randint(1, 3)).title()
            text = f"'''{title}''' {d.paragraph(rng, lang)}\n\n== {d.words(rng, lang, 2).title()} ==\n{d.paragraph(rng, lang)}\n\n"
            text += "".join(f"* [[{d.words(rng, lang, 2).title()}]]\n" for _ in range(rng.randint(1, 5)))
            text += f"\n[[Category:{rng.choice(['Garden', 'Kitchen', 'Travel', 'Notes', 'Howto'])}]]\n"
            r = s.post(f"{base}/api.php", data={"action": "edit", "title": title, "text": text,
                                                "summary": "seed", "token": csrf, "format": "json"}).json()
            if r.get("edit", {}).get("result") == "Success":
                pages.append(title)
            else:
                problems.append(f"wiki edit {title}: {str(r)[:200]}")
    log(f"wiki: {len(users)} users, {len(pages)} pages")
    return {"users": users, "pages": pages}


# --- Nextcloud -----------------------------------------------------------------

def seed_nextcloud(env, accounts):
    base = "http://cloud.lab.test"
    s = session()
    s.auth = ("labadmin", env["ADMIN_PASSWORD"])
    s.headers["OCS-APIRequest"] = "true"
    users = []
    for a in accounts:
        r = s.post(f"{base}/ocs/v1.php/cloud/users", params={"format": "json"}, data={
            "userid": a["username"], "password": a["password"], "email": a["email"], "displayName": a["name"],
        })
        if not check(r, f"nextcloud user {a['username']}") or r.json()["ocs"]["meta"]["statuscode"] != 100:
            problems.append(f"nextcloud user {a['username']}: {r.text[:200]}")
            continue
        users.append({"username": a["username"], "password": a["password"]})
        us = session()
        us.auth = (a["username"], a["password"])
        dav = f"{base}/remote.php/dav/files/{a['username']}"
        for folder in rng.sample(["Projects", "Receipts", "Photos", "Notes", "Účty", "Reisen"], 3):
            us.request("MKCOL", f"{dav}/{folder}")
            for _ in range(rng.randint(1, 4)):
                fname, data, ctype = d.a_file(rng)
                check(us.put(f"{dav}/{folder}/{fname}", data=data, headers={"Content-Type": ctype}), "nextcloud put", (201, 204))
    log(f"nextcloud: {len(users)} users")
    return {"users": users}


# --- Vikunja -------------------------------------------------------------------

def seed_vikunja(env, accounts):
    base = "http://todo.lab.test/api/v1"
    users = []
    for a in accounts:
        # Vikunja refuses dots in user names.
        a = dict(a, username=a["username"].replace(".", "_"))
        r = requests.post(f"{base}/register", json={"username": a["username"], "email": a["email"], "password": a["password"]})
        if not check(r, f"vikunja register {a['username']}"):
            continue
        r = requests.post(f"{base}/login", json={"username": a["username"], "password": a["password"]})
        if not check(r, "vikunja login"):
            continue
        token = r.json()["token"]
        h = {"Authorization": f"Bearer {token}"}
        projects = []
        for _ in range(rng.randint(1, 3)):
            r = requests.put(f"{base}/projects", headers=h, json={"title": d.words(rng, "en", 2).title(), "description": d.sentence(rng)})
            if not check(r, "vikunja project"):
                continue
            pid = r.json()["id"]
            projects.append(pid)
            for _ in range(rng.randint(2, 8)):
                check(requests.put(f"{base}/projects/{pid}/tasks", headers=h, json={
                    "title": d.sentence(rng)[:120], "description": f"<p>{d.paragraph(rng)}</p>",
                    "priority": rng.randint(0, 4), "due_date": f"2027-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T12:00:00Z",
                }), "vikunja task")
        users.append({"username": a["username"], "password": a["password"], "projects": projects})
    log(f"vikunja: {len(users)} users")
    return {"users": users}


# --- File storage ----------------------------------------------------------------

FOLDERS = d.STORAGE_FOLDERS
BUCKETS = ["lab-archive", "lab-media", "lab-exports"]


def seed_file_browser(env, accounts):
    base = "http://files.lab.test/api"
    r = requests.post(f"{base}/login", json={"username": "labadmin", "password": env["ADMIN_PASSWORD"], "recaptcha": ""})
    if not check(r, "file browser admin login"):
        return {"users": []}
    h = {"X-Auth": r.text.strip()}
    for folder in FOLDERS[:5]:
        for _ in range(rng.randint(1, 3)):
            fname, data, _ = d.storage_file(rng)
            check(requests.post(f"{base}/resources/{requests.utils.quote(folder)}/{requests.utils.quote(fname)}",
                                params={"override": "true"}, headers=h, data=data), "file browser put")
    users = []
    for a in accounts:
        r = requests.post(f"{base}/users", headers=h, json={
            "what": "user", "which": [], "current_password": env["ADMIN_PASSWORD"],
            "data": {"username": a["username"], "password": a["password"], "scope": ".", "locale": "en",
                     "viewMode": "list", "perm": {"admin": False, "execute": False, "create": True, "rename": True,
                                                  "modify": True, "delete": True, "share": True, "download": True}},
        })
        if check(r, f"file browser user {a['username']}", (200, 201)):
            users.append({"username": a["username"], "password": a["password"]})
    log(f"file browser: {len(users)} users")
    return {"users": users}


def seed_storage(env):
    """Folders and files in dufs, WebDAV, the SeaweedFS filer and S3, and
    the shared sync account the rclone personas use."""
    admin = ("labadmin", env["ADMIN_PASSWORD"])
    for host in ("dufs.lab.test", "dav.lab.test"):
        for folder in FOLDERS:
            url = f"http://{host}/{requests.utils.quote(folder)}"
            requests.request("MKCOL", url + "/", auth=admin)
            for _ in range(rng.randint(1, 4)):
                fname, data, ctype = d.storage_file(rng)
                check(requests.put(f"{url}/{requests.utils.quote(fname)}", auth=admin, data=data,
                                   headers={"Content-Type": ctype}), f"{host} put", (200, 201, 204))
    for folder in FOLDERS[:5]:
        for _ in range(rng.randint(1, 4)):
            fname, data, ctype = d.storage_file(rng)
            check(requests.post(f"http://filer.lab.test/shared/{requests.utils.quote(folder)}/",
                                files={"file": (fname, data, ctype)}), "filer post", (200, 201))
    sync = {"user": "sync", "password": env["SYNC_PASSWORD"], "obscured": rclone_lab.obscure(env["SYNC_PASSWORD"]),
            "s3_key": env["S3_SYNC_KEY"], "s3_secret": env["S3_SYNC_SECRET"], "buckets": BUCKETS}
    with tempfile.TemporaryDirectory() as tmp:
        renv = rclone_lab.environment(sync, tmp)
        for b in BUCKETS:
            st, _ = rclone_lab.run(["mkdir", f"s3:{b}"], renv)
            if st != 0:
                problems.append(f"s3 bucket {b}: rclone exit {st}")
                continue
            local = os.path.join(tmp, b)
            os.makedirs(local)
            for _ in range(rng.randint(2, 6)):
                fname, data, _ = d.storage_file(rng)
                with open(os.path.join(local, fname), "wb") as f:
                    f.write(data)
            st, _ = rclone_lab.run(["copy", local, f"s3:{b}/{rng.choice(FOLDERS)}"], renv)
            if st != 0:
                problems.append(f"s3 copy to {b}: rclone exit {st}")
        st, _ = rclone_lab.run(["mkdir", "dav:sync"], renv)
        st2, _ = rclone_lab.run(["mkdir", "dufs:sync"], renv)
        if st or st2:
            problems.append(f"sync folders: rclone exit {st}, {st2}")
    log("storage: dufs, WebDAV, filer and S3 seeded")
    return sync


# --- Hasura --------------------------------------------------------------------

def seed_hasura(env):
    url = "http://graphql.lab.test/v1/metadata"
    h = {"x-hasura-admin-secret": env["HASURA_SECRET"]}
    tables = ["categories", "products", "customers", "orders", "order_items", "reviews"]
    args = [{"type": "pg_track_table", "args": {"source": "default", "table": {"schema": "public", "name": t}}} for t in tables]
    rels = [
        ("products", "category", "category_id"), ("orders", "customer", "customer_id"),
        ("order_items", "order", "order_id"), ("order_items", "product", "product_id"),
        ("reviews", "product", "product_id"),
    ]
    for table, rel, col in rels:
        args.append({"type": "pg_create_object_relationship", "args": {
            "source": "default", "table": table, "name": rel, "using": {"foreign_key_constraint_on": col}}})
    arr = [("categories", "products", "products", "category_id"), ("customers", "orders", "orders", "customer_id"),
           ("orders", "items", "order_items", "order_id"), ("products", "reviews", "reviews", "product_id")]
    for table, rel, other, col in arr:
        args.append({"type": "pg_create_array_relationship", "args": {
            "source": "default", "table": table, "name": rel,
            "using": {"foreign_key_constraint_on": {"table": other, "column": col}}}})
    # Anonymous read access to the catalogue (like a public storefront).
    for t in ["categories", "products", "reviews"]:
        args.append({"type": "pg_create_select_permission", "args": {
            "source": "default", "table": t, "role": "anonymous",
            "permission": {"columns": "*", "filter": {}, "allow_aggregations": True}}})
    r = requests.post(url, headers=h, json={"type": "bulk", "args": args})
    check(r, "hasura metadata")
    log("hasura: tables tracked")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--env", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--users", type=int, default=16)
    a = ap.parse_args()
    env = read_env(a.env)
    accounts, seen = [], set()
    while len(accounts) < a.users:
        u = d.username(rng)
        if u in seen:
            continue
        seen.add(u)
        accounts.append({"username": u, "name": d.name(rng), "email": d.email(rng, u), "password": d.password(rng)})
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    out["wp"] = seed_wordpress(env, accounts)
    out["gitea"] = seed_gitea(env, accounts)
    out["wiki"] = seed_wiki(env, accounts)
    out["cloud"] = seed_nextcloud(env, accounts)
    out["todo"] = seed_vikunja(env, accounts)
    out["files"] = seed_file_browser(env, accounts)
    out["sync"] = seed_storage(env)
    seed_hasura(env)
    out["hasura_secret"] = env["HASURA_SECRET"]
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(out, f, indent=1)
    empty = [k for k in ("wp", "gitea", "wiki", "cloud", "todo", "files") if not out[k]["users"]]
    log(f"{len(problems)} problems")
    if empty:
        log(f"FAILED: no accounts in {', '.join(empty)}")
        sys.exit(1)


if __name__ == "__main__":
    main()
