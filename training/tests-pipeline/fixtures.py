"""Builds the tiny synthetic dataset the pipeline tests run on.

Nothing here is real data, and nothing is committed as data: every test
builds its raw directory in a temporary directory from the generators
below, so the repository holds code only (training/README.md).

- `recordings/benign/<run>/export/`: two C7 exports (contract C7) of a made-up
  benign lab run: personas on loopback addresses, the lab hosts of the
  manifest, one host no source lists, one request without Host and one
  with two Host headers, a redacted
  header, bodies, a non-UTF-8 target, and repeats that differ only in a
  session token, so deduplication has work to do.
- `sources/payloadsallthethings/`: a Git repository laid out like
  PayloadsAllTheThings, with a few made-up payloads, including files the
  manifest's paths exclude.

`manifest(...)` writes a manifest whose entries are copied from the real
training/data/manifest.yaml, so the tests exercise the real flags; only
the payload list's pin points at the fixture repository's commit.
"""

import base64
import copy
import gzip
import hashlib
import json
import os
import pathlib
import subprocess

import yaml

TRAINING = pathlib.Path(__file__).resolve().parent.parent
REAL_MANIFEST = TRAINING / "data" / "manifest.yaml"

PERSONAS = 6
RUNS = ("20261209T000000Z", "20261210T000000Z")
HOSTS = ("wp.lab.test", "git.lab.test", "wiki.lab.test", "todo.lab.test", "cloud.lab.test", "www.lab.test")
UNLISTED_HOST = "old.lab.test"


def _event(run, n, persona, method, target, headers, body=b"", state="none", flags=()):
    ev = {
        "id": f"01JF{run[:8]}{n:010d}",
        "time": "2026-12-09T16:47:16.000Z",
        "site": "default",
        "client": {"address": f"127.0.{persona}.0", "port": 40000 + n},
        "peer": {"address": "127.0.0.0", "port": 40000 + n},
        "headers": [],
        "body": {
            "state": state,
            "size_bytes": None if state == "none" else (len(body) + 100 if state == "truncated" else len(body)),
            "prefix_base64": base64.b64encode(body).decode(),
        },
        "decisions": [],
        "action": "allow",
        "status": None,
        "enforced_by": None,
        "failure_reason": None,
        "duration_ms": 0.1,
        "revision": 1,
        "flags": ["sampled", "unredacted", *flags],
        "label": "none",
    }
    for key, value in (("method", method), ("target", target)):
        if isinstance(value, str):
            value = value.encode()
        try:
            ev[key] = value.decode("utf-8")
        except UnicodeDecodeError:
            ev[key + "_base64"] = base64.b64encode(value).decode()
    for name, value in headers:
        if value is None:
            ev["headers"].append({"name": name, "value": None, "redacted_bytes": 41})
        else:
            ev["headers"].append({"name": name, "value": value})
    return ev


def events(run):
    """The events of one fixture run, in commit order."""
    out = []
    n = 0
    words = ("shell", "o'brien", "select a table", "1 + 1", "cat /etc/motd", "<b>bold</b>")
    for persona in range(1, PERSONAS + 1):
        ua = f"Mozilla/5.0 (fixture persona {persona % 3})"
        for i, host in enumerate(HOSTS):
            for repeat in range(2):
                n += 1
                # The same request twice with a fresh session token: one record after dedup.
                token = hashlib.sha256(f"{run}{n}".encode()).hexdigest()[:24]
                headers = [("Host", host), ("User-Agent", ua), ("Cookie", f"session={token}")]
                word = words[(persona + i) % len(words)]
                out.append(_event(run, n, persona, "GET", f"/search?q={word.replace(' ', '+')}&p={persona}", headers))
            n += 1
            body = json.dumps({"title": f"note {persona} from {host}", "text": words[persona % len(words)]}).encode()
            headers = [("Host", host), ("Content-Type", "application/json"), ("Authorization", None)]
            out.append(_event(run, n, persona, "POST", f"/api/items/{persona}", headers, body, "complete"))
        n += 1
        out.append(_event(run, n, persona, "GET", "/old", [("Host", UNLISTED_HOST)]))
    n += 1
    out.append(_event(run, n, 1, "GET", b"/caf\xe9", [("Host", "www.lab.test")]))
    n += 1
    out.append(_event(run, n, 2, "POST", "/upload", [("Host", "wiki.lab.test"), ("Content-Type", "text/plain")],
                      b"partial upload", "truncated"))
    n += 1
    out.append(_event(run, n, 3, "GET", "/nohost", []))
    n += 1
    out.append(_event(run, n, 4, "GET", "/twohosts", [("Host", "wp.lab.test"), ("Host", "cloud.lab.test")]))
    return out


def write_export(run_dir, evs):
    """Writes evs as a C7 export: events.jsonl.gz, then manifest.json.

    run_dir is the export's own directory, `<run>/export/` as
    `scripts/infra run benign` uploads it."""
    run_dir.mkdir(parents=True)
    data = run_dir / "events.jsonl.gz"
    with gzip.open(data, "wt", encoding="utf-8", newline="\n") as f:
        for ev in evs:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")
    meta = {
        "format": "shrike-events",
        "format_version": 1,
        "created_at": "2026-12-09T17:33:49.854Z",
        "shriked_version": "0.0.0",
        "instance": "fixture",
        "since": "2026-12-09T00:00:00.000Z",
        "until": "2026-12-09T17:32:16.296Z",
        "event_count": len(evs),
        "normaliser_versions": [2],
        "data": {"file": "events.jsonl.gz", "size_bytes": data.stat().st_size,
                 "sha256": hashlib.sha256(data.read_bytes()).hexdigest()},
        "redaction": {"placeholder": "__redacted_<n>__",
                      "unredacted_count": sum("unredacted" in e["flags"] for e in evs)},
    }
    (run_dir / "manifest.json").write_text(json.dumps(meta, indent=2) + "\n")


PAYLOAD_FILES = {
    "SQL Injection/Intruder/fixture-sqli.txt": "' or 1=1-- \n1 union select null,null\n\nadmin'--\n",
    "SQL Injection/Intruder/payloads-sql-blind-fixture.txt": "excluded by the manifest's paths\n",
    "XSS Injection/Intruders/fixture-xss.txt": "<script>alert(1)</script>\n<img src=x onerror=alert(1)>\n",
    "Directory Traversal/Intruder/fixture-traversal.txt": "../../../../etc/passwd\n..%2f..%2fetc%2fpasswd\n",
    "Directory Traversal/Intruder/dotdotpwn.txt": "excluded by the manifest's paths\n",
    "Command Injection/Intruder/fixture-cmdi.txt": ";id\n|cat /etc/passwd\n",
    "SQL Injection/README.md": "not selected by paths\n",
    "Upload Insecure Files/Extension PHP/extensions.lst": ".php\r\n.phtml\r\n.php%00.gif\r\n",
    "Upload Insecure Files/Extension PHP/shell.php": "not selected by paths\n",
}


def payload_repo(path, files=None):
    """A Git repository like PayloadsAllTheThings (or of files, path -> text); returns its commit."""
    for rel, text in (PAYLOAD_FILES if files is None else files).items():
        f = path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(path),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-10T00:00:00Z", "GIT_COMMITTER_DATE": "2026-12-10T00:00:00Z",
    }

    def git(*args):
        return subprocess.run(["git", "-C", str(path), "-c", "commit.gpgsign=false", *args],
                              check=True, capture_output=True, env=env).stdout.decode().strip()

    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "fixture")
    return git("rev-parse", "HEAD")


def export_dir(root, run):
    """Where run's export lies in the raw directory."""
    return root / "recordings" / "benign" / run / "export"


def build_raw(root):
    """The raw directory; returns the payload repository's commit."""
    for run in RUNS:
        write_export(export_dir(root, run), events(run))
    return payload_repo(root / "sources" / "payloadsallthethings")


# Real manifest entries used by the tests: the three sources the adapters
# read, plus one source without an adapter, one in split none and one live.
USED = ("benign-lab", "benign-lab-test", "payloadsallthethings", "stackexchange", "sqlmap-payload-files", "live-capture")


def manifest(path, pin, edit=None):
    """Writes a manifest of the USED real entries; edit(sources) may change them."""
    with open(REAL_MANIFEST, encoding="utf-8") as f:
        real = {s["name"]: s for s in yaml.safe_load(f)["sources"]}
    sources = [copy.deepcopy(real[n]) for n in USED]
    pat = sources[2]
    pat["licence_url"] = pat["licence_url"].replace(pat["pin"], pin)
    pat["pin"] = pin
    if edit:
        edit({s["name"]: s for s in sources})
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump({"version": 1, "sources": sources}, f, sort_keys=False)
    return path
