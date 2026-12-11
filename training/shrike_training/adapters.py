"""Readers that turn one kind of source into common records (ingest).

A source is read only through the adapter registered for its name in
ADAPTERS; a source without one is reported and not read. Each adapter
verifies the source's content against what pins it before reading:

- C7 event exports (benign lab captures): the export manifest's sha256 and
  event_count (dev-docs/contracts/events.md, "Export").
- Git sources: the manifest's commit pin; files are read from that commit's
  tree, never from the working tree, and filtered by the manifest's paths.

Downloads will be checked against the manifest's sha256 by the first
download adapter.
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


# ---------------------------------------------------------- C7 event exports


def host_of(target, headers):
    """The request's host, or None when it has none or is ambiguous.

    The rule of the manifest's `hosts` field (training/data/README.md): the
    host of an absolute-form target wins (as nginx does), else the value of
    the one Host header; lowercased, port and trailing dot removed. More
    than one Host header gives None, so such a request is not read. Raises
    ValueError on an absolute-form target that does not parse.
    """
    if target[:7].lower() == b"http://" or target[:8].lower() == b"https://":
        host = urllib.parse.urlsplit(target.decode("latin-1")).hostname
        return host.rstrip(".") if host else None
    values = [value for name, value in headers if name.lower() == b"host"]
    if len(values) != 1:
        return None
    v = values[0].decode("latin-1").strip().lower()
    if v.startswith("["):
        v = v[: v.find("]") + 1]
    elif ":" in v:
        v = v.rsplit(":", 1)[0]
    return v.rstrip(".") or None


class EventsExport:
    """Exports of `shriked events export` (contract C7), one per run.

    Layout under the raw directory, mirroring object storage as
    `scripts/infra run benign` uploads it: `recordings/benign/<run>/export/`
    holds the export (`manifest.json` and its data file); the run's other
    files (summary, metrics, persona stats) are not read. One capture
    holds every lab application, so each event goes to the source whose
    `hosts` list its Host; events of other hosts are counted, not read.

    Only lab captures are read: the lab records with redaction off, so
    every event of the export must carry the flag `unredacted`
    (`redaction.unredacted_count == event_count`); a redacted export, from
    any other instance, is refused.

    Client and peer addresses are never copied into records: in the lab
    they are loopback, one /24 per persona almost always (issue #85), and
    they are not a feature in any case. Personas are numbered per run in
    order of their client address's first appearance, and the record's
    group is `<run>/p<number>`, so the split keeps one persona's requests
    on one side without any trace of the address.
    """

    location = ("recordings", "benign")
    FORMAT = "shrike-events"
    FORMAT_VERSIONS = (1,)
    EXPORT_DIR = "export"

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
        report["exports"] = {}
        for run in runs:
            yield from self._read_run(source, run, owner, report["runs"].setdefault(run.name, {}), report["exports"])

    def _read_run(self, source, run, owner, rep, exports):
        export = run / self.EXPORT_DIR
        meta = self._check_export(export)
        # What was read, for the stage's inputs: the export's own identity.
        exports[run.name] = {
            "sha256": meta["data"]["sha256"],
            "event_count": meta["event_count"],
            "instance": meta.get("instance"),
            "since": meta.get("since"),
            "until": meta.get("until"),
        }
        placeholder = meta["redaction"]["placeholder"]
        personas = {}
        rep.update(events=0, read=0, other_source=0, no_host=0, unlisted_hosts={})
        with gzip.open(export / meta["data"]["file"], "rt", encoding="utf-8", newline="\n") as f:
            for n, line in enumerate(f, 1):
                rep["events"] += 1
                try:
                    ev = json.loads(line)
                    method = records.get_bytes(ev, "method")
                    target = records.get_bytes(ev, "target")
                    headers = [(records.get_bytes(h, "name"), _header_value(h, placeholder)) for h in ev["headers"]]
                    body, state = _body(ev)
                    host = host_of(target, headers)
                except (json.JSONDecodeError, KeyError, TypeError, ValueError, records.RecordError) as e:
                    raise SourceError(f"{run}: event on line {n} is malformed: {e}") from None
                # Numbered over every event, before routing, so all sources
                # reading this run agree on the numbers.
                client = (ev.get("client") or {}).get("address") or "-"
                persona = personas.setdefault(client, len(personas))
                if host is None:
                    rep["no_host"] += 1
                    continue
                if owner.get(host) != source["name"]:
                    if host in owner:
                        rep["other_source"] += 1
                    else:
                        rep["unlisted_hosts"][host] = rep["unlisted_hosts"].get(host, 0) + 1
                    continue
                rep["read"] += 1
                yield records.request_record(
                    id=f"{source['name']}/{run.name}/{ev['id']}",
                    source=source["name"],
                    licence=source["licence"],
                    label="benign",
                    group=f"{run.name}/p{persona}",
                    method=method,
                    target=target,
                    headers=headers,
                    body=body,
                    body_state=state,
                )
        if rep["events"] != meta["event_count"]:
            raise SourceError(f"{run}: {rep['events']} events, the export manifest says {meta['event_count']}")

    def _check_export(self, export):
        path = export / "manifest.json"
        if not path.is_file():
            raise SourceError(f"{path} is missing; an export without it is incomplete (C7)")
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
            # Every field read below must be present.
            _ = (meta["data"]["file"], meta["data"]["sha256"], meta["event_count"],
                 meta["redaction"]["placeholder"], meta["redaction"]["unredacted_count"])
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            raise SourceError(f"{path} is not a C7 export manifest: {e!r}") from None
        if meta.get("format") != self.FORMAT or meta.get("format_version") not in self.FORMAT_VERSIONS:
            raise SourceError(f"{path}: format {meta.get('format')!r} version {meta.get('format_version')!r} is not one this pipeline reads")
        if meta["redaction"]["unredacted_count"] != meta["event_count"]:
            raise SourceError(
                f"{path}: {meta['redaction']['unredacted_count']} of {meta['event_count']} events unredacted; "
                "a benign lab capture is recorded with redaction off, so this is not one"
            )
        data = export / meta["data"]["file"]
        if data.parent != export or not data.is_file():
            raise SourceError(f"{export}: data file {meta['data']['file']!r} is missing")
        digest = sha256_file(data)
        if digest != meta["data"]["sha256"]:
            raise SourceError(f"{data}: sha256 {digest} does not match the export manifest's {meta['data']['sha256']}")
        return meta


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


# ------------------------------------------------------- Attack lab exports


def _epoch(ts):
    import datetime
    return datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def load_ground_truth(path):
    """The driver's windows (labs/attack/driver/drive.py), sorted by start,
    as (start, end, record). Raises if any two windows overlap: the driver
    runs strictly sequentially, so overlap means a corrupt sidecar and the
    label of an event in the overlap would be ambiguous."""
    import json as _json
    wins = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                w = _json.loads(line)
                start, end = _epoch(w["start"]), _epoch(w["end"])
                _ = (w["tool"], w["intended_class"], w["target"], w["split_target"], w["kind"])
            except (ValueError, KeyError, TypeError) as e:
                raise SourceError(f"{path}: window on line {n} is malformed: {e}") from None
            wins.append((start, end, w))
    wins.sort()
    for (_, e0, _w0), (s1, _, _w1) in zip(wins, wins[1:]):
        if s1 < e0:
            raise SourceError(f"{path}: ground-truth windows overlap; the driver must run sequentially")
    return wins


class AttackLabExport:
    """Exports of `scripts/infra run attack` (contract C7) with their
    ground-truth sidecar, one run each.

    Layout under the raw directory, as object storage holds it:
    `recordings/attack/<run>/export/` is the C7 export; `ground-truth.jsonl`
    beside it maps the driver runs to labels (labs/attack/README.md). An
    event belongs to the run (window) whose [start, end] covers its `time`;
    its label is that run's `intended_class` (attack) or `benign` (the
    baseline hard negatives). Events in no window (fail-open probes, setup
    noise) are counted, not read.

    One recording feeds four sources, held out by target application so a
    test target is never trained on:

        attack-lab             attack traffic, training targets   (auto)
        attack-lab-test        attack traffic, held-out targets   (test)
        attack-lab-benign      benign baseline, training targets  (auto)
        attack-lab-benign-test benign baseline, held-out targets  (test)

    Each instance reads only the (kind, split_target) pair it is registered
    for. The label is recorded entirely outside the request (the sidecar), so
    it never reaches a model feature. Client and peer addresses are never
    copied into records (the lab is synthetic and they are not a feature);
    the record's group is `<run>/<target>`, so the split keeps one target's
    requests together.
    """

    location = ("recordings", "attack")
    FORMAT = "shrike-events"
    FORMAT_VERSIONS = (1,)
    EXPORT_DIR = "export"
    GROUND_TRUTH = "ground-truth.jsonl"

    def __init__(self, kind, split_target):
        self.want_kind = kind              # "attack" or "benign"
        self.want_split = split_target     # "train" or "test"

    def read(self, source, raw, manifest, report):
        want = "benign" if self.want_kind == "benign" else "attack"
        if source["kind"] != want:
            raise SourceError(f"{source['name']}: expected a {want} source, not {source['kind']}")
        base = raw.joinpath(*self.location)
        if not base.is_dir():
            raise SourceError(f"{base} is missing: copy the attack-lab captures from object storage there")
        runs = sorted(p for p in base.iterdir() if p.is_dir())
        if not runs:
            raise SourceError(f"{base} holds no runs")
        report["runs"] = {}
        report["exports"] = {}
        for run in runs:
            yield from self._read_run(source, run, report["runs"].setdefault(run.name, {}), report["exports"])

    def _read_run(self, source, run, rep, exports):
        import bisect
        export = run / self.EXPORT_DIR
        meta = _check_unredacted_export(export)
        gt_path = run / self.GROUND_TRUTH
        if not gt_path.is_file():
            raise SourceError(f"{gt_path} is missing: an attack-lab run without its ground truth cannot be labelled")
        wins = load_ground_truth(gt_path)
        starts = [w[0] for w in wins]
        exports[run.name] = {"sha256": meta["data"]["sha256"], "event_count": meta["event_count"],
                             "instance": meta.get("instance"), "windows": len(wins)}
        placeholder = meta["redaction"]["placeholder"]
        rep.update(events=0, read=0, unlabelled=0, other_kind=0, other_split=0)
        with gzip.open(export / meta["data"]["file"], "rt", encoding="utf-8", newline="\n") as f:
            for n, line in enumerate(f, 1):
                rep["events"] += 1
                try:
                    ev = json.loads(line)
                    t = _epoch(ev["time"])
                    method = records.get_bytes(ev, "method")
                    target_b = records.get_bytes(ev, "target")
                    headers = [(records.get_bytes(h, "name"), _header_value(h, placeholder)) for h in ev["headers"]]
                    body, state = _body(ev)
                except (json.JSONDecodeError, KeyError, TypeError, ValueError, records.RecordError) as e:
                    raise SourceError(f"{run}: event on line {n} is malformed: {e}") from None
                i = bisect.bisect_right(starts, t) - 1
                w = wins[i][2] if 0 <= i < len(wins) and wins[i][0] <= t <= wins[i][1] else None
                if w is None:
                    rep["unlabelled"] += 1
                    continue
                if w["kind"] != self.want_kind:
                    rep["other_kind"] += 1
                    continue
                if w["split_target"] != self.want_split:
                    rep["other_split"] += 1
                    continue
                label = "benign" if self.want_kind == "benign" else w["intended_class"]
                rep["read"] += 1
                yield records.request_record(
                    id=f"{source['name']}/{run.name}/{ev['id']}",
                    source=source["name"],
                    licence=source["licence"],
                    label=label,
                    group=f"{run.name}/{w['target']}",
                    method=method,
                    target=target_b,
                    headers=headers,
                    body=body,
                    body_state=state,
                )
        if rep["events"] != meta["event_count"]:
            raise SourceError(f"{run}: {rep['events']} events, the export manifest says {meta['event_count']}")


def _check_unredacted_export(export):
    """A C7 export recorded with redaction off (lab and honeypot only), as
    `adapters.EventsExport._check_export` requires, shared by the lab adapters."""
    path = export / "manifest.json"
    if not path.is_file():
        raise SourceError(f"{path} is missing; an export without it is incomplete (C7)")
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
        _ = (meta["data"]["file"], meta["data"]["sha256"], meta["event_count"],
             meta["redaction"]["placeholder"], meta["redaction"]["unredacted_count"])
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        raise SourceError(f"{path} is not a C7 export manifest: {e!r}") from None
    if meta.get("format") != "shrike-events" or meta.get("format_version") not in (1,):
        raise SourceError(f"{path}: format {meta.get('format')!r} version {meta.get('format_version')!r} is not one this pipeline reads")
    if meta["redaction"]["unredacted_count"] != meta["event_count"]:
        raise SourceError(
            f"{path}: {meta['redaction']['unredacted_count']} of {meta['event_count']} events unredacted; "
            "a lab capture is recorded with redaction off, so this is not one")
    data = export / meta["data"]["file"]
    if data.parent != export or not data.is_file():
        raise SourceError(f"{export}: data file {meta['data']['file']!r} is missing")
    digest = sha256_file(data)
    if digest != meta["data"]["sha256"]:
        raise SourceError(f"{data}: sha256 {digest} does not match the export manifest's {meta['data']['sha256']}")
    return meta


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
    "attack-lab": AttackLabExport("attack", "train"),
    "attack-lab-test": AttackLabExport("attack", "test"),
    "attack-lab-benign": AttackLabExport("benign", "train"),
    "attack-lab-benign-test": AttackLabExport("benign", "test"),
    "payloadsallthethings": GitPayloadList(PAYLOADSALLTHETHINGS_CLASSES),
}
