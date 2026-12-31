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

import yaml

from . import records
from .hardneg import HardNegatives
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


# Tools the attack-lab driver runs (labs/attack/driver/drive.py). Training
# tools may feed the train sources; held-out tools never do, whatever target
# they were run against (decision 0006 rules 4 and 7, data README "Held-out
# tools and families"): sqlmap is evaluation only (rule 4), ZAP and dalfox
# are held-out tools (rule 7), and nuclei's tag runs over http/ use templates
# nobody has reviewed. tplmap and SSTImap are held out under rule 7 if they
# are ever run: the product owner's 2026-12-11 rule-4 decision allows
# training on SSTImap's recordings as far as the licence goes, but the
# hold-out table keeps it on the test side until it says otherwise. A window
# of any other tool is refused, so a new tool needs a decision here. The
# same decision allows training on commix, XSStrike and ghauri, and the
# product owner's 2026-12-12 decision on nikto (GPL-2.0).
# Tools whose recordings wait for a product-owner decision under decision
# 0006 rule 4 are kept out of the train sources like a held-out tool until it
# is made; none does now.
TRAIN_TOOLS = frozenset({"baseline", "ffuf", "payload-xxe", "ghauri", "commix", "xsstrike", "nuclei", "nikto"})
PENDING_TOOLS = frozenset()
HELD_OUT_TOOLS = frozenset({"sqlmap", "dalfox", "zap", "tplmap", "sstimap", "nuclei-tags"})

# More events than this share outside every window (and outside the excluded
# windows) means a broken sidecar or a clock problem, not lab noise.
MAX_UNLABELLED_SHARE = 0.01
# Likewise for events inside a window of another host: a few are a scanner
# probing virtual hosts; many mean a wrong host in the sidecar.
MAX_HOST_MISMATCH_SHARE = 0.01

# What the lab's User-Agent values are replaced with: the browser strings
# the benign lab's personas send (labs/benign/personas/labdata.py, BROWSERS
# then MOBILE; a test keeps the two equal), so no replacement value occurs
# only in attack data. In the lab the header names the tool (ffuf, nikto,
# sqlmap...) or the baseline's one browser, a proxy for the label; dropping
# it instead would make "no User-Agent" the proxy, since every other source
# has one. The value is chosen by a hash of the request's method, target and
# body, so identical requests get the identical header and stay duplicates
# for dedup (spec 10.4, decision 0006 rule 7).
LAB_USER_AGENTS = tuple(ua.encode() for ua in (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; SM-A536B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
))


def lab_user_agent(method, target, body):
    """The browser User-Agent that replaces a lab request's own: chosen by its
    content (method, target, body; not its id), so equal requests get equal
    values (LAB_USER_AGENTS)."""
    d = hashlib.sha256(method + b"\0" + target + b"\0" + body).digest()
    return LAB_USER_AGENTS[int.from_bytes(d[:4], "big") % len(LAB_USER_AGENTS)]


def _windows(path, required):
    """Lines of a window sidecar as (start, end, record), sorted; `required`
    are the keys each record must carry."""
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
                _ = tuple(w[k] for k in required)
            except (ValueError, KeyError, TypeError) as e:
                raise SourceError(f"{path}: window on line {n} is malformed: {e}") from None
            if end < start:
                raise SourceError(f"{path}: window on line {n} ends before it starts")
            wins.append((start, end, w))
    wins.sort(key=lambda x: (x[0], x[1]))
    return wins


def load_ground_truth(path):
    """The driver's windows (labs/attack/driver/drive.py), sorted by start,
    as (start, end, record). Raises if any two windows overlap: the driver
    runs strictly sequentially, so overlap means a corrupt sidecar and the
    label of an event in the overlap would be ambiguous. Windows may touch
    (one's start equal to the previous one's end); an event at that instant
    belongs to the later window. Raises on a tool that is neither a training
    nor a held-out tool."""
    wins = _windows(path, ("tool", "intended_class", "target", "host", "split_target", "kind"))
    for (_, e0, _w0), (s1, _, _w1) in zip(wins, wins[1:]):
        if s1 < e0:
            raise SourceError(f"{path}: ground-truth windows overlap; the driver must run sequentially")
    for _, _, w in wins:
        if w["tool"] not in TRAIN_TOOLS | PENDING_TOOLS | HELD_OUT_TOOLS:
            raise SourceError(f"{path}: tool {w['tool']!r} is neither a training, a pending nor a held-out tool "
                              "(adapters.TRAIN_TOOLS, PENDING_TOOLS, HELD_OUT_TOOLS)")
    return wins


def _in_any(wins, starts, t):
    import bisect
    i = bisect.bisect_right(starts, t) - 1
    return i if 0 <= i < len(wins) and wins[i][0] <= t <= wins[i][1] else None


class AttackLabExport:
    """Exports of `scripts/infra run attack` (contract C7) with their
    ground-truth sidecar, one run each.

    Layout under the raw directory, as object storage holds it:
    `recordings/attack/<run>/` holds `export/` (the C7 export),
    `ground-truth.jsonl` (the driver's windows: tool, class, target, host),
    `excluded-windows.jsonl` (the spans in which the lab sent traffic of its
    own, the fail-open check; their events are dropped; it must hold a
    `failopen-check` window when the run has a `failopen.txt`) and
    `lab-commit.txt` (the commit of the lab that made the run). Only the runs
    the source lists in `runs` are read, each with the `lab_commit` its
    `lab-commit.txt` must equal, so a run made with another driver, or
    re-uploaded with other code behind it, is never ingested by accident.

    The target hold-out does not rest on the driver alone: a window on this
    source's side of the split (`split_target`) whose host is not in the
    source's `hosts` fails the run.

    An event belongs to the window whose [start, end] covers its `time` AND
    whose host is the event's host; its label is that window's
    `intended_class` (attack) or `benign` (the baseline hard negatives).
    Events in an excluded window, in no window, or for another host (a
    scanner probing virtual hosts) are counted, not read. More than 1 % of
    events in no window, or more than 1 % for another host, fails the run: a
    broken sidecar, clock or host name would otherwise drop everything
    quietly.

    One recording feeds four sources, held out by target application so a
    test target is never trained on:

        attack-lab             attack traffic, training targets   (auto)
        attack-lab-test        attack traffic, held-out targets   (test)
        attack-lab-benign      benign baseline, training targets  (auto)
        attack-lab-benign-test benign baseline, held-out targets  (test)

    Held-out tools (HELD_OUT_TOOLS) never reach a train source, whatever
    target they ran against, nor do tools still waiting for a decision under
    decision 0006 rule 4 (PENDING_TOOLS). The label is recorded entirely outside the
    request (the sidecar). Every User-Agent value is replaced by one of the
    benign lab's browser strings, chosen by a hash of the request's method,
    target and body (LAB_USER_AGENTS): in the lab it names the tool (ffuf,
    nikto, sqlmap...) or the baseline's one browser, a proxy for the label.
    Other headers still differ by tool (the header set and order, Accept,
    Accept-Encoding, Connection); that residual fingerprint is a known
    limitation (dev-docs/attack-lab/README.md).
    Client and peer addresses are never copied (the lab is synthetic and they
    are not a feature). The record's group is `<run>/<target>`; split
    assigns attack-lab records by tool, class and deduplication key instead
    (`split.split_group`, issue #117). Its id carries the tool
    (`<source>/<run>/<tool>/<event>`), for that and for a cap per tool and
    class.
    """

    location = ("recordings", "attack")
    FORMAT = "shrike-events"
    FORMAT_VERSIONS = (1,)
    EXPORT_DIR = "export"
    GROUND_TRUTH = "ground-truth.jsonl"
    EXCLUDED = "excluded-windows.jsonl"
    COMMIT = "lab-commit.txt"

    def __init__(self, kind, split_target):
        self.want_kind = kind              # "attack" or "benign"
        self.want_split = split_target     # "train" or "test"

    def read(self, source, raw, manifest, report):
        want = "benign" if self.want_kind == "benign" else "attack"
        if source["kind"] != want:
            raise SourceError(f"{source['name']}: expected a {want} source, not {source['kind']}")
        listed = {r["run"]: r["lab_commit"] for r in source.get("runs") or []}
        if not listed:
            raise SourceError(f"{source['name']}: lists no runs; an attack-lab source reads only the runs it lists")
        hosts = set(source.get("hosts") or [])
        if not hosts:
            raise SourceError(f"{source['name']}: lists no hosts; an attack-lab source holds out by host")
        base = raw.joinpath(*self.location)
        if not base.is_dir():
            raise SourceError(f"{base} is missing: copy the attack-lab captures from object storage there")
        present = {p.name for p in base.iterdir() if p.is_dir()}
        missing = [r for r in listed if r not in present]
        if missing:
            raise SourceError(f"{base}: listed runs missing: {', '.join(missing)}")
        report["unlisted_runs"] = sorted(present - set(listed))
        report["runs"] = {}
        report["exports"] = {}
        for name, commit in listed.items():
            yield from self._read_run(source, base / name, commit, hosts,
                                      report["runs"].setdefault(name, {}), report["exports"])

    def _read_run(self, source, run, want_commit, hosts, rep, exports):
        export = run / self.EXPORT_DIR
        meta = _check_unredacted_export(export)
        data = export / meta["data"]["file"]
        if data.parent != export or not data.is_file():
            raise SourceError(f"{export}: data file {meta['data']['file']!r} is missing")
        digest = sha256_file(data)
        if digest != meta["data"]["sha256"]:
            raise SourceError(f"{data}: sha256 {digest} does not match the export manifest's {meta['data']['sha256']}")
        for name in (self.GROUND_TRUTH, self.EXCLUDED, self.COMMIT):
            if not (run / name).is_file():
                raise SourceError(f"{run / name} is missing: an attack-lab run needs its ground truth, its "
                                  "excluded windows and its lab commit")
        commit = (run / self.COMMIT).read_text(encoding="utf-8").strip()
        if commit != want_commit:
            raise SourceError(f"{run / self.COMMIT}: {commit!r}, the manifest lists lab_commit {want_commit}")
        wins = load_ground_truth(run / self.GROUND_TRUTH)
        for _, _, w in wins:
            if w["split_target"] == self.want_split and w["host"] not in hosts:
                raise SourceError(f"{run}: a {w['split_target']} window has host {w['host']!r}, which is not "
                                  f"in {source['name']}'s hosts; the target hold-out would break")
        starts = [w[0] for w in wins]
        excl = _windows(run / self.EXCLUDED, ("reason",))
        if (run / "failopen.txt").is_file() and not any(w["reason"] == "failopen-check" for _, _, w in excl):
            raise SourceError(f"{run / self.EXCLUDED}: the run checked fail-open (failopen.txt) but excludes "
                              "no failopen-check window, so its probes would be labelled")
        excl_starts = [w[0] for w in excl]
        exports[run.name] = {"sha256": meta["data"]["sha256"], "event_count": meta["event_count"],
                             "instance": meta.get("instance"), "windows": len(wins),
                             "excluded_windows": len(excl), "lab_commit": commit}
        placeholder = meta["redaction"]["placeholder"]
        rep.update(events=0, read=0, unlabelled=0, excluded=0, host_mismatch=0, other_kind=0,
                   other_split=0, held_out_tool=0, pending_tool=0, user_agent_replaced=0)
        with gzip.open(data, "rt", encoding="utf-8", newline="\n") as f:
            for n, line in enumerate(f, 1):
                rep["events"] += 1
                try:
                    ev = json.loads(line)
                    t = _epoch(ev["time"])
                    method = records.get_bytes(ev, "method")
                    target_b = records.get_bytes(ev, "target")
                    headers = [(records.get_bytes(h, "name"), _header_value(h, placeholder)) for h in ev["headers"]]
                    body, state = _body(ev)
                    host = host_of(target_b, headers)
                except (json.JSONDecodeError, KeyError, TypeError, ValueError, records.RecordError) as e:
                    raise SourceError(f"{run}: event on line {n} is malformed: {e}") from None
                if _in_any(excl, excl_starts, t) is not None:
                    rep["excluded"] += 1
                    continue
                i = _in_any(wins, starts, t)
                if i is None:
                    rep["unlabelled"] += 1
                    continue
                w = wins[i][2]
                if host != w["host"]:
                    rep["host_mismatch"] += 1
                    continue
                if w["kind"] != self.want_kind:
                    rep["other_kind"] += 1
                    continue
                if w["split_target"] != self.want_split:
                    rep["other_split"] += 1
                    continue
                if self.want_split == "train" and w["tool"] in HELD_OUT_TOOLS:
                    rep["held_out_tool"] += 1
                    continue
                if self.want_split == "train" and w["tool"] in PENDING_TOOLS:
                    rep["pending_tool"] += 1
                    continue
                ua = lab_user_agent(method, target_b, body)
                kept = [(k, ua if k.lower() == b"user-agent" else v) for k, v in headers]
                rep["user_agent_replaced"] += sum(k.lower() == b"user-agent" for k, _ in headers)
                label = "benign" if self.want_kind == "benign" else w["intended_class"]
                rep["read"] += 1
                yield records.request_record(
                    id=f"{source['name']}/{run.name}/{w['tool']}/{ev['id']}",
                    source=source["name"],
                    licence=source["licence"],
                    label=label,
                    group=f"{run.name}/{w['target']}",
                    method=method,
                    target=target_b,
                    headers=kept,
                    body=body,
                    body_state=state,
                )
        if rep["events"] != meta["event_count"]:
            raise SourceError(f"{run}: {rep['events']} events, the export manifest says {meta['event_count']}")
        if rep["events"] and rep["unlabelled"] > MAX_UNLABELLED_SHARE * rep["events"]:
            raise SourceError(f"{run}: {rep['unlabelled']} of {rep['events']} events are in no window "
                              f"(more than {MAX_UNLABELLED_SHARE:.0%}): check the sidecar and the clocks")
        if rep["events"] and rep["host_mismatch"] > MAX_HOST_MISMATCH_SHARE * rep["events"]:
            raise SourceError(f"{run}: {rep['host_mismatch']} of {rep['events']} events are in a window of "
                              f"another host (more than {MAX_HOST_MISMATCH_SHARE:.0%}): check the sidecar's hosts")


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

# ------------------------------------------------ CRS regression tests (go-ftw)


class CrsRegressionTests:
    """The OWASP CRS regression tests (go-ftw YAML) in Git: one request record per test stage that expects a
    rule of its file's family to match.

    Layout: `sources/<name>/` under the raw directory holds the pinned commit, as for GitPayloadList; files are
    read from that commit's tree and filtered by the manifest's paths. The class of a file comes from its
    directory under `tests/regression/tests/` (`families`, for example REQUEST-932-APPLICATION-ATTACK-RCE ->
    cmdi); a selected file of a directory with no class fails ingest, so a family is added on purpose.

    - **Attacks only, for now.** A stage is read when its `output.log.expect_ids` holds a rule id of its
      file's family (`<family number>xxx`). Stages that expect no match (`no_expect_ids`, false-positive
      tests) would be benign, and stages that expect only other rules belong to other families; both are
      counted and not read yet (`not_read`), so benign train does not move with this source.
    - **The request** is the stage's `input`: method, `uri` (default `/`), headers in their order, `data` as
      the body. `encoded_request` (a raw request in base64) is not read yet and is counted. go-ftw's
      transport fields (dest_addr, port, protocol, version) are not part of a record.
    - **A form body without a Content-Type** gets `application/x-www-form-urlencoded`: the tests that send
      one expect the rule to match on the body's parameters (ARGS), which the WAF under test reads as a
      form; read as a raw body, the record would not hold the field the test is about. Counted
      (`content_type_added`).
    - **The harness's constant headers** would teach the model the source, not the attack, so they are
      replaced by exact value only; any other value of those headers is the test's own and kept, since some
      tests put the attack there (a User-Agent carrying a command). Both replacements are counted:
      - User-Agent `OWASP CRS test agent` (HARNESS_USER_AGENT) becomes a lab browser's (lab_user_agent, by
        content), as for the attack lab;
      - go-ftw's default `Accept` (HARNESS_ACCEPT), which no other source sends, becomes BROWSER_ACCEPT, the
        navigation Accept of the benign lab's browsers (the most common Accept value of benign train,
        61,919 of 97,069 records in E's split).
    - **Group**: the file (one rule), so a rule's tests land on one side of the split.
    """

    BASE = "tests/regression/tests/"
    HARNESS_USER_AGENT = b"OWASP CRS test agent"
    HARNESS_ACCEPT = (b"text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,"
                      b"image/png,*/*;q=0.5")
    BROWSER_ACCEPT = b"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"

    def __init__(self, families):
        self.families = families

    def read(self, source, raw, manifest, report):
        repo = raw / "sources" / source["name"]
        if not repo.is_dir():
            raise SourceError(f"{repo} is missing: fetch {source['origin']} at {source['pin']} there")
        pin = source["pin"]
        _git(repo, "cat-file", "-e", f"{pin}^{{commit}}")
        files = [p.decode("utf-8") for p in _git(repo, "ls-tree", "-r", "-z", "--name-only", pin).split(b"\0") if p]
        chosen = [f for f in select_paths(files, source.get("paths")) if f.endswith(".yaml")]
        if not chosen:
            raise SourceError(f"{source['name']}: paths select no test file at {pin}")
        report["commit"] = pin
        report["files"] = {}
        report["not_read"] = {"expect_no_match": 0, "expect_other_rules": 0, "no_expectation": 0,
                              "encoded_request": 0}
        report["content_type_added"] = 0
        report["user_agent_replaced"] = 0
        report["accept_replaced"] = 0
        for path in sorted(chosen):
            family = path[len(self.BASE):].split("/", 1)[0] if path.startswith(self.BASE) else None
            label = self.families.get(family)
            if label is None:
                raise SourceError(f"{source['name']}: no class for test directory {family!r} ({path}); add it to the "
                                  f"adapter's families")
            number = family.split("-")[1]
            data = _git(repo, "cat-file", "blob", f"{pin}:{path}")
            try:
                doc = yaml.safe_load(data)
                tests = doc["tests"]
            except (yaml.YAMLError, KeyError, TypeError) as e:
                raise SourceError(f"{source['name']}: {path} is not a go-ftw test file: {e}") from None
            count = 0
            for t_index, test in enumerate(tests):
                for s_index, stage in enumerate(test.get("stages") or []):
                    inp, log = stage.get("input") or {}, (stage.get("output") or {}).get("log") or {}
                    expect = [str(i) for i in log.get("expect_ids") or []]
                    if not any(i.startswith(number) for i in expect):
                        why = ("expect_no_match" if log.get("no_expect_ids") and not expect else
                               "expect_other_rules" if expect else "no_expectation")
                        report["not_read"][why] += 1
                        continue
                    if "encoded_request" in inp:
                        report["not_read"]["encoded_request"] += 1
                        continue
                    yield self._record(source, path, test.get("test_id", t_index + 1), s_index, inp, label, report)
                    count += 1
            report["files"][path] = {"label": label, "records": count, "sha256": hashlib.sha256(data).hexdigest()}

    @staticmethod
    def _record(source, path, test_id, s_index, inp, label, report):
        def b(v):
            return str(v).encode("utf-8")
        method = b(inp.get("method", "GET"))
        target = b(inp.get("uri", "/"))
        body = b(inp["data"]) if inp.get("data") is not None else b""
        headers = [(b(k), b(v)) for k, v in (inp.get("headers") or {}).items()]
        if body and not any(k.lower() == b"content-type" for k, _ in headers):
            headers.append((b"Content-Type", b"application/x-www-form-urlencoded"))
            report["content_type_added"] += 1
        harness = CrsRegressionTests
        ua = lab_user_agent(method, target, body)
        out = []
        for k, v in headers:
            if k.lower() == b"user-agent" and v == harness.HARNESS_USER_AGENT:
                out.append((k, ua))
                report["user_agent_replaced"] += 1
            elif k.lower() == b"accept" and v == harness.HARNESS_ACCEPT:
                out.append((k, harness.BROWSER_ACCEPT))
                report["accept_replaced"] += 1
            else:
                out.append((k, v))
        headers = out
        return records.request_record(
            id=f"{source['name']}/{path}:{test_id}:{s_index}",
            source=source["name"],
            licence=source["licence"],
            label=label,
            group=f"{source['name']}/{path}",
            method=method,
            target=target,
            headers=headers,
            body=body,
            body_state="complete" if body else "none",
        )


# CRS regression tests: test directory -> class of spec 9.2. Rule family 932 (remote command execution: Unix
# and Windows shells, PowerShell) first (issue #262 memo); other families are added here on purpose.
CRS_FAMILIES = {
    "REQUEST-932-APPLICATION-ATTACK-RCE": "cmdi",
}

# Source name -> adapter. Sources not listed here are not read yet.
ADAPTERS = {
    "benign-lab": EventsExport(),
    "benign-lab-test": EventsExport(),
    "benign-lab-storage": EventsExport(),
    "attack-lab": AttackLabExport("attack", "train"),
    "attack-lab-test": AttackLabExport("attack", "test"),
    "attack-lab-benign": AttackLabExport("benign", "train"),
    "attack-lab-benign-test": AttackLabExport("benign", "test"),
    "payloadsallthethings": GitPayloadList(PAYLOADSALLTHETHINGS_CLASSES),
    "hard-negatives": HardNegatives(),
    "crs-regression-tests": CrsRegressionTests(CRS_FAMILIES),
}
