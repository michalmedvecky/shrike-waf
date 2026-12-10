"""Readers that turn one kind of source into common records (ingest).

A source is read only through the adapter registered for its name in
ADAPTERS; a source without one is reported and not read. Each adapter
verifies the source's content against what pins it before reading:

- C7 event exports (benign lab captures): the export manifest's sha256 and
  event_count (dev-docs/contracts/events.md, "Export").
- Git sources: the manifest's commit pin; files are read from that commit's
  tree, never from the working tree, and filtered by the manifest's paths.
- Downloads: the manifest's sha256 (verify_download).
"""

import gzip
import hashlib
import json
import re
import subprocess
import urllib.parse

from . import records
from .stage import sha256_file


class SourceError(Exception):
    """A source's content is missing, does not match its pin or hash, or is malformed."""


# ---------------------------------------------------------------- downloads


def verify_download(source, path):
    """Checks a download against the manifest's sha256.

    Returns the file's hash. With sha256 still null (never ingested), the
    hash is returned for the operator to write into the manifest
    (training/data/README.md, field sha256); the ingest report lists it.
    """
    digest = sha256_file(path)
    want = source.get("sha256")
    if want is not None and digest != want:
        raise SourceError(f"{path}: sha256 {digest} does not match the manifest's {want} for {source['name']}")
    return digest


# ---------------------------------------------------------- C7 event exports


def host_of(target, headers):
    """The request's host, lowercase, without port or trailing dot, or None."""
    if target[:7].lower() == b"http://" or target[:8].lower() == b"https://":
        host = urllib.parse.urlsplit(target.decode("latin-1")).hostname
        return host.rstrip(".") if host else None
    for name, value in headers:
        if name.lower() == b"host":
            v = value.decode("latin-1").strip().lower()
            if v.startswith("["):
                v = v[: v.find("]") + 1]
            elif ":" in v:
                v = v.rsplit(":", 1)[0]
            return v.rstrip(".") or None
    return None


class EventsExport:
    """Exports of `shriked events export` (contract C7), one per run.

    Layout under the raw directory, mirroring object storage:
    `recordings/benign/<run>/manifest.json` and its data file. One capture
    holds every lab application, so each event goes to the source whose
    `hosts` list its Host; events of other hosts are counted, not read.

    Client and peer addresses are never copied into records: in the lab
    they are loopback, one per persona (issue #85), and they are not a
    feature in any case. A hash of the client address stands in for the
    persona in the record's group (run and persona), so the split keeps one
    persona's requests on one side.
    """

    location = ("recordings", "benign")
    FORMAT = "shrike-events"
    FORMAT_VERSIONS = (1,)

    def read(self, source, raw, manifest, report):
        if source["kind"] != "benign":
            raise SourceError(f"{source['name']}: the events adapter reads benign sources only, not {source['kind']}")
        base = raw.joinpath(*self.location)
        if not base.is_dir():
            raise SourceError(f"{base} is missing: copy the captures from object storage there")
        runs = sorted(p for p in base.iterdir() if p.is_dir())
        if not runs:
            raise SourceError(f"{base} holds no runs")
        owner = manifest.host_owner()
        report["runs"] = {}
        for run in runs:
            yield from self._read_run(source, run, owner, report["runs"].setdefault(run.name, {}))

    def _read_run(self, source, run, owner, rep):
        meta = self._check_export(run)
        placeholder = meta["redaction"]["placeholder"]
        rep.update(events=0, read=0, other_source=0, no_host=0, unlisted_hosts={})
        with gzip.open(run / meta["data"]["file"], "rt", encoding="utf-8", newline="\n") as f:
            for n, line in enumerate(f, 1):
                rep["events"] += 1
                try:
                    ev = json.loads(line)
                    method = records.get_bytes(ev, "method")
                    target = records.get_bytes(ev, "target")
                    headers = [(records.get_bytes(h, "name"), _header_value(h, placeholder)) for h in ev["headers"]]
                    body, state = _body(ev)
                except (json.JSONDecodeError, KeyError, TypeError, ValueError, records.RecordError) as e:
                    raise SourceError(f"{run}: event on line {n} is malformed: {e}") from None
                host = host_of(target, headers)
                if host is None:
                    rep["no_host"] += 1
                    continue
                if owner.get(host) != source["name"]:
                    if host in owner:
                        rep["other_source"] += 1
                    else:
                        rep["unlisted_hosts"][host] = rep["unlisted_hosts"].get(host, 0) + 1
                    continue
                if source["live_traffic"] and "unredacted" in ev.get("flags", []):
                    raise SourceError(f"{run}: event {ev['id']} was stored unredacted; live data must be redacted at capture (spec 10.5.3)")
                rep["read"] += 1
                yield records.request_record(
                    id=f"{source['name']}/{run.name}/{ev['id']}",
                    source=source["name"],
                    licence=source["licence"],
                    label="benign",
                    group=f"{run.name}/{_persona(ev)}",
                    method=method,
                    target=target,
                    headers=headers,
                    body=body,
                    body_state=state,
                )
        if rep["events"] != meta["event_count"]:
            raise SourceError(f"{run}: {rep['events']} events, the export manifest says {meta['event_count']}")

    def _check_export(self, run):
        path = run / "manifest.json"
        if not path.is_file():
            raise SourceError(f"{path} is missing; an export without it is incomplete (C7)")
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
            # Every field read below must be present.
            _ = (meta["data"]["file"], meta["data"]["sha256"], meta["event_count"], meta["redaction"]["placeholder"])
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            raise SourceError(f"{path} is not a C7 export manifest: {e!r}") from None
        if meta.get("format") != self.FORMAT or meta.get("format_version") not in self.FORMAT_VERSIONS:
            raise SourceError(f"{path}: format {meta.get('format')!r} version {meta.get('format_version')!r} is not one this pipeline reads")
        data = run / meta["data"]["file"]
        if data.parent != run or not data.is_file():
            raise SourceError(f"{run}: data file {meta['data']['file']!r} is missing")
        digest = sha256_file(data)
        if digest != meta["data"]["sha256"]:
            raise SourceError(f"{data}: sha256 {digest} does not match the export manifest's {meta['data']['sha256']}")
        return meta


def _persona(ev):
    """A stand-in for the persona: a hash of the client address, which itself never enters a record."""
    client = (ev.get("client") or {}).get("address") or "-"
    return hashlib.sha256(client.encode("utf-8")).hexdigest()[:12]


def _header_value(h, placeholder):
    """A header's value; a redacted one becomes the placeholder for its length (C7)."""
    if h.get("value") is None and h.get("value_base64") is None:
        if "redacted_bytes" not in h:
            raise records.RecordError("header without value or redacted_bytes")
        return placeholder.replace("<n>", str(h["redacted_bytes"])).encode()
    return records.get_bytes(h, "value")


def _body(ev):
    """(body, body_state) as C7 "Reading a record back into fields" says."""
    b = ev["body"]
    if b["state"] == "none" or "body_withheld" in ev.get("flags", []):
        return b"", "none"
    prefix = records.get_bytes(b, "prefix")
    size = b.get("size_bytes")
    truncated = b["state"] == "truncated" or (size is not None and len(prefix) < size)
    return prefix, "truncated" if truncated else "complete"


# ------------------------------------------------------- Git payload lists


def glob_regex(pattern):
    """A manifest paths pattern as a regex: `**/` any directories, `*` and `?` within one."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def select_paths(files, patterns):
    """Files matched by patterns; `!` excludes, and the last match wins."""
    if not patterns:
        return list(files)
    compiled = [(p.startswith("!"), glob_regex(p.lstrip("!"))) for p in patterns]
    chosen = []
    for f in files:
        keep = False
        for negate, rx in compiled:
            if rx.match(f):
                keep = not negate
        if keep:
            chosen.append(f)
    return chosen


def _git(repo, *args):
    try:
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout
    except subprocess.CalledProcessError as e:
        raise SourceError(f"{repo}: git {' '.join(args)} failed: {e.stderr.decode(errors='replace').strip()}") from None


class GitPayloadList:
    """A payload collection in Git: one value record per non-empty line.

    Layout: `sources/<name>/` under the raw directory is a clone that
    contains the pinned commit. The class of each file comes from its first
    path component (`classes`); a selected file whose directory has no
    class fails ingest, so a new directory is labelled on purpose. Each
    file is one group, so a list never straddles train and validation.
    """

    def __init__(self, classes):
        self.classes = classes

    def read(self, source, raw, manifest, report):
        repo = raw / "sources" / source["name"]
        if not repo.is_dir():
            raise SourceError(f"{repo} is missing: clone {source['origin']} there")
        pin = source["pin"]
        _git(repo, "cat-file", "-e", f"{pin}^{{commit}}")
        files = [p.decode("utf-8") for p in _git(repo, "ls-tree", "-r", "-z", "--name-only", pin).split(b"\0") if p]
        chosen = select_paths(files, source.get("paths"))
        if not chosen:
            raise SourceError(f"{source['name']}: paths select no file at {pin}")
        report["commit"] = pin
        report["files"] = {}
        for path in sorted(chosen):
            top = path.split("/", 1)[0]
            label = self.classes.get(top)
            if label is None:
                raise SourceError(f"{source['name']}: no class for directory {top!r} ({path}); add it to the adapter's classes")
            data = _git(repo, "cat-file", "blob", f"{pin}:{path}")
            count = 0
            for n, line in enumerate(data.split(b"\n"), 1):
                value = line.rstrip(b"\r")
                if not value.strip():
                    continue
                count += 1
                yield records.value_record(
                    id=f"{source['name']}/{path}:{n}",
                    source=source["name"],
                    licence=source["licence"],
                    label=label,
                    group=f"{source['name']}/{path}",
                    value=value,
                )
            report["files"][path] = {"label": label, "values": count, "sha256": hashlib.sha256(data).hexdigest()}


# PayloadsAllTheThings: top-level directory -> class of spec 9.2, for the
# directories its manifest paths select at the pin.
PAYLOADSALLTHETHINGS_CLASSES = {
    "Command Injection": "cmdi",
    "Directory Traversal": "traversal",
    "File Inclusion": "traversal",
    "LDAP Injection": "other_attack",
    "NoSQL Injection": "other_attack",
    "Open Redirect": "other_attack",
    "SQL Injection": "sqli",
    "Server Side Template Injection": "ssti",
    "XSS Injection": "xss",
    "XXE Injection": "xxe",
}

# Source name -> adapter. Sources not listed here are not read yet.
ADAPTERS = {
    "benign-lab": EventsExport(),
    "benign-lab-test": EventsExport(),
    "payloadsallthethings": GitPayloadList(PAYLOADSALLTHETHINGS_CLASSES),
}
