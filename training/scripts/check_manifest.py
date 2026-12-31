#!/usr/bin/env python3
"""Check training/data/manifest.yaml against its schema and rules.

Usage: python3 -I training/scripts/check_manifest.py [MANIFEST]

Exit codes: 0 valid, 1 invalid, 2 usage error. Errors go to stderr, one per
line, in the repository's message format (what failed, where, what to do).

The shape checks below mirror training/data/manifest.schema.json by hand,
so the only dependency is PyYAML; training/tests/test_check_manifest.py
fails if the two drift apart. The cross-field rules are documented in
training/data/README.md and are what the W10 pipeline relies on. Each rule
is one `add(...)` line, and the tests hold one fixture per rule.
"""

import pathlib
import re
import sys
import urllib.parse

import yaml

DEFAULT_MANIFEST = pathlib.Path(__file__).resolve().parent.parent / "data" / "manifest.yaml"

VERSION = 1
TOP_FIELDS = {"version", "sources"}
SOURCE_REQUIRED = {
    "name", "description", "kind", "origin", "pin", "licence", "licence_url",
    "attribution", "licence_review", "split", "live_traffic", "public_model",
}
SOURCE_OPTIONAL = {
    "paths", "sha256", "generators", "targets", "inputs", "hosts",
    "expected_requests", "storage", "max_age_days", "runs",
}
GENERATOR_FIELDS = {"name", "origin", "pin", "licence", "licence_url"}
TARGET_FIELDS = {"name", "origin", "pin", "licence"}
REVIEW_FIELDS = {"outcome", "notes", "reviewed_at"}
RUN_FIELDS = {"run", "lab_commit"}
KINDS = ("attack", "benign", "mixed")
OUTCOMES = ("cleared", "eval_only", "excluded", "proposed")
# Ordered from least to most restrictive; a derived source is at least as
# restrictive as each of its inputs. `transfer`: an unlabelled benign set that
# gets a teacher's probabilities only (issue #296); never train, validation or test.
SPLITS = ("auto", "transfer", "test", "none")
# Splits whose data trains a model, with labels (auto) or with a teacher's targets (transfer).
TRAINED = ("auto", "transfer")

NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
URL_RE = re.compile(r"^https?://[^\s]+$")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
# A recording run as scripts/infra stamps it: 20261211T090513Z.
RUN_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
GITHUB_HOSTS = {"github.com", "www.github.com"}

# Licence labels that are not SPDX ids (training/data/README.md).
LICENCE_UNKNOWN = "unknown"
LICENCE_PRIVATE = "private"


class _Loader(yaml.SafeLoader):
    """Safe loader that rejects duplicate keys and keeps dates as strings."""


def _mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark
            )
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)
_Loader.add_constructor("tag:yaml.org,2002:timestamp", yaml.SafeLoader.construct_yaml_str)


def load(path):
    with open(path, encoding="utf-8") as f:
        return yaml.load(f, Loader=_Loader)


def _is_text(v):
    return isinstance(v, str) and v.strip() != ""


def _is_url(v):
    return isinstance(v, str) and URL_RE.match(v) is not None


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_github(url):
    return urllib.parse.urlsplit(url).netloc.lower() in GITHUB_HOSTS


def _keys(obj, allowed, required, where, errors):
    for k in sorted(set(obj) - allowed, key=str):
        errors.append(f"{where}: unknown key {k} (allowed: {', '.join(sorted(allowed))})")
    for k in sorted(required - set(obj)):
        errors.append(f"{where}: missing key {k}")


def _shape_pinned(items, fields, where, errors):
    """Shape of generators and targets: lists of pinned third-party projects."""
    if not isinstance(items, list) or not items:
        errors.append(f"{where}: must be a non-empty list")
        return
    for i, t in enumerate(items):
        w = f"{where}[{i}]"
        if not isinstance(t, dict):
            errors.append(f"{w}: must be a mapping")
            continue
        _keys(t, fields, fields, w, errors)
        for k in ("name", "pin", "licence"):
            if k in t and not _is_text(t[k]):
                errors.append(f"{w}.{k}: must be a non-empty string")
        for k in ("origin", "licence_url"):
            if k in t and not _is_url(t[k]):
                errors.append(f"{w}.{k}: must be an http(s) URL")


def _shape_source(s, where, errors):
    """Schema checks for one source; returns False if rules cannot run."""
    if not isinstance(s, dict):
        errors.append(f"{where}: must be a mapping")
        return False
    before = len(errors)
    _keys(s, SOURCE_REQUIRED | SOURCE_OPTIONAL, SOURCE_REQUIRED, where, errors)

    def bad(key, what):
        errors.append(f"{where}: {key} {what}")

    if "name" in s and not (isinstance(s["name"], str) and NAME_RE.match(s["name"])):
        bad("name", "must be a lowercase RFC 1123 label, such as payloadsallthethings")
    if "description" in s and not _is_text(s["description"]):
        bad("description", "must be a non-empty string")
    if "kind" in s and s["kind"] not in KINDS:
        bad("kind", f"must be one of {', '.join(KINDS)}")
    if "origin" in s and not (s["origin"] == "local" or _is_url(s["origin"])):
        bad("origin", "must be an http(s) URL or local")
    if "pin" in s and s["pin"] is not None and not _is_text(s["pin"]):
        bad("pin", "must be null or a non-empty string")
    if "paths" in s and not (isinstance(s["paths"], list) and s["paths"] and all(_is_text(p) for p in s["paths"])):
        bad("paths", "must be a non-empty list of non-empty strings")
    if "sha256" in s and s["sha256"] is not None and not (isinstance(s["sha256"], str) and SHA256_RE.match(s["sha256"])):
        bad("sha256", "must be null or 64 lowercase hex digits")
    if "licence" in s and not _is_text(s["licence"]):
        bad("licence", "must be a non-empty string (an SPDX id, unknown, own or private)")
    if "licence_url" in s and s["licence_url"] is not None and not _is_url(s["licence_url"]):
        bad("licence_url", "must be null or an http(s) URL")
    if "attribution" in s and s["attribution"] is not None and not _is_text(s["attribution"]):
        bad("attribution", "must be null or a non-empty string")
    if "generators" in s:
        _shape_pinned(s["generators"], GENERATOR_FIELDS, f"{where}: generators", errors)
    if "targets" in s:
        _shape_pinned(s["targets"], TARGET_FIELDS, f"{where}: targets", errors)
    if "inputs" in s and not (isinstance(s["inputs"], list) and s["inputs"] and all(isinstance(n, str) and NAME_RE.match(n) for n in s["inputs"])):
        bad("inputs", "must be a non-empty list of source names")
    if "hosts" in s and not (
        isinstance(s["hosts"], list) and s["hosts"]
        and all(isinstance(h, str) and HOST_RE.match(h) for h in s["hosts"])
        and len(set(s["hosts"])) == len(s["hosts"])
    ):
        bad("hosts", "must be a non-empty list of distinct lowercase host names, such as wp.lab.test")
    if "runs" in s:
        runs = s["runs"]
        if not (isinstance(runs, list) and runs and all(isinstance(r, dict) for r in runs)):
            bad("runs", "must be a non-empty list of {run, lab_commit} mappings")
        else:
            for i, r in enumerate(runs):
                w = f"{where}: runs[{i}]"
                _keys(r, RUN_FIELDS, RUN_FIELDS, w, errors)
                if "run" in r and not (isinstance(r["run"], str) and RUN_RE.match(r["run"])):
                    errors.append(f"{w}: run must be a run stamp, such as 20261211T115127Z")
                if "lab_commit" in r and not (isinstance(r["lab_commit"], str) and COMMIT_RE.match(r["lab_commit"])):
                    errors.append(f"{w}: lab_commit must be a full 40-digit commit SHA")
            ids = [r.get("run") for r in runs]
            if len(set(ids)) != len(ids):
                bad("runs", "lists a run twice")
    if "expected_requests" in s and not (_is_int(s["expected_requests"]) and s["expected_requests"] >= 0):
        bad("expected_requests", "must be a whole number, at least 0")
    r = s.get("licence_review")
    if "licence_review" in s:
        w = f"{where}: licence_review"
        if not isinstance(r, dict):
            errors.append(f"{w}: must be a mapping")
        else:
            _keys(r, REVIEW_FIELDS, REVIEW_FIELDS, w, errors)
            if "outcome" in r and r["outcome"] not in OUTCOMES:
                errors.append(f"{w}.outcome: must be one of {', '.join(OUTCOMES)}")
            if "notes" in r and not _is_text(r["notes"]):
                errors.append(f"{w}.notes: must be a non-empty string")
            if "reviewed_at" in r and not (isinstance(r["reviewed_at"], str) and DATE_RE.match(r["reviewed_at"])):
                errors.append(f'{w}.reviewed_at: must be a date such as "2026-12-03"')
    if "split" in s and s["split"] not in SPLITS:
        bad("split", f"must be one of {', '.join(SPLITS)}")
    for k in ("live_traffic", "public_model"):
        if k in s and not isinstance(s[k], bool):
            bad(k, "must be true or false")
    if "storage" in s and not _is_text(s["storage"]):
        bad("storage", "must be a non-empty string")
    if "max_age_days" in s and not (_is_int(s["max_age_days"]) and s["max_age_days"] >= 1):
        bad("max_age_days", "must be a whole number of days, at least 1")
    return len(errors) == before


def _rules_source(s, by_name, where, errors):
    """Cross-field rules for one source whose shape is valid."""

    def add(msg):
        errors.append(f"{where}: {msg}")

    outcome = s["licence_review"]["outcome"]
    split = s["split"]
    live = s["live_traffic"]
    public = s["public_model"]
    remote = s["origin"] != "local"
    commit = s["pin"] is not None and COMMIT_RE.match(s["pin"]) is not None
    github = remote and _is_github(s["origin"])

    # Live traffic (spec 10.5).
    if live and public:
        add("live_traffic sources must have public_model false (spec 10.5.6)")
    if live and "storage" not in s:
        add("live_traffic sources need storage (spec 10.5.4)")
    if live and "max_age_days" not in s:
        add("live_traffic sources need max_age_days (spec 10.5.4)")
    if live and remote:
        add("live_traffic sources must have origin local")
    if live and s["licence"] != LICENCE_PRIVATE:
        add(f"live_traffic sources must have licence {LICENCE_PRIVATE}")
    if not live and "storage" in s:
        add("storage applies only to live_traffic sources; remove it")
    if not live and "max_age_days" in s:
        add("max_age_days applies only to live_traffic sources; remove it")
    if not live and s["licence"] == LICENCE_PRIVATE:
        add(f"licence {LICENCE_PRIVATE} is only for live_traffic sources")

    # Licence review and split.
    if s["licence"] == LICENCE_UNKNOWN and split in TRAINED:
        add("licence unknown requires split test or none until the licence is cleared (spec 10.3)")
    if outcome == "eval_only" and split != "test":
        add("licence_review outcome eval_only requires split test")
    if outcome == "excluded" and split != "none":
        add("licence_review outcome excluded requires split none, so the pipeline never reads it")
    if outcome == "proposed" and split not in ("test", "none"):
        add("licence_review outcome proposed requires split test or none until it is decided")
    if public and split != "auto":
        add("public_model true requires split auto (public_model means it may train the public model)")
    if split == "transfer" and (s["kind"] != "benign" or live):
        add("split transfer requires kind benign and live_traffic false (it gets a teacher's targets, no labels)")

    # Pins and provenance.
    if remote and s["pin"] is None:
        add("public sources need a pin (a full commit SHA, or a release label for downloads)")
    if remote and s["licence_url"] is None:
        add("public sources need licence_url")
    if github and urllib.parse.urlsplit(s["origin"]).scheme != "https":
        add("GitHub origin must use https")
    if github and s["pin"] is not None and not commit:
        add("pin of a GitHub source must be a full 40-digit commit SHA, not a branch or tag")
    if github and s["pin"] is not None and s["licence_url"] is not None and s["pin"] not in s["licence_url"]:
        add("licence_url of a GitHub source must point at the pinned commit")
    if remote and split in TRAINED and s["attribution"] is None:
        add("public sources that may be trained on need attribution for the model card")
    if not remote and s["pin"] is not None:
        add("pin applies only to public sources; pin generators or targets instead")
    if "paths" in s and not commit:
        add("paths applies only to sources pinned by a full commit SHA")
    if "sha256" in s and (commit or not remote):
        add("sha256 applies only to downloads without a commit pin; the commit already fixes the content")
    if remote and not github and s["pin"] is not None and not commit and "sha256" not in s:
        add("downloads without a commit pin need sha256 (null until ingest fills it in)")
    for p in s.get("generators", []) + s.get("targets", []):
        if _is_github(p["origin"]) and urllib.parse.urlsplit(p["origin"]).scheme != "https":
            add(f"GitHub origin of {p['name']} must use https")
        if _is_github(p["origin"]) and not COMMIT_RE.match(p["pin"]):
            add(f"pin of {p['name']} must be a full 40-digit commit SHA, not a branch or tag")
        if _is_github(p["origin"]) and "licence_url" in p and p["pin"] not in p["licence_url"]:
            add(f"licence_url of {p['name']} must point at its pinned commit")

    # Derived sources.
    for n in s.get("inputs", []):
        other = by_name.get(n)
        if n == s["name"]:
            add("inputs must not name the source itself")
            continue
        if other is None:
            add(f"input {n} is not a source in this manifest")
            continue
        if SPLITS.index(split) < SPLITS.index(other["split"]):
            add(f"split {split} is less restrictive than input {n} (split {other['split']})")
        if public and not other["public_model"]:
            add(f"public_model true requires every input to have public_model true; {n} has false")
        if other["live_traffic"] and not live:
            add(f"input {n} is live traffic, so this source must have live_traffic true and the live rules")
    if "inputs" in s and remote:
        add("inputs applies only to local sources built from other sources")

    # Recordings of several applications, divided between sources by Host.
    if "hosts" in s and remote:
        add("hosts applies only to local sources recorded from several applications")
    if "runs" in s and remote:
        add("runs applies only to local sources recorded in runs (the attack lab)")

    # Volume planning for the benign test and validation sets (spec 10.3).
    if s["kind"] != "attack" and split != "none" and "expected_requests" not in s:
        add("benign and mixed sources need expected_requests (an estimate is fine)")
    if s["kind"] == "attack" and "expected_requests" in s:
        add("expected_requests counts benign requests; remove it from attack sources")


def check(doc, file="manifest"):
    """Returns a list of error messages; empty means valid."""
    errors = []
    if not isinstance(doc, dict):
        return [f"{file}: must be a mapping with version and sources"]
    _keys(doc, TOP_FIELDS, TOP_FIELDS, file, errors)
    if "version" in doc and (not _is_int(doc["version"]) or doc["version"] != VERSION):
        errors.append(f"{file}: version must be {VERSION}")
    sources = doc.get("sources")
    if "sources" in doc and not (isinstance(sources, list) and sources):
        errors.append(f"{file}: sources must be a non-empty list")
        return errors
    seen = {}
    valid = []
    for i, s in enumerate(sources or []):
        name = s.get("name") if isinstance(s, dict) else None
        where = f'{file}: source "{name}"' if isinstance(name, str) else f"{file}: sources[{i}]"
        if isinstance(name, str):
            if name in seen:
                errors.append(f"{where}: duplicate name (also sources[{seen[name]}]); names must be unique")
            else:
                seen[name] = i
        if _shape_source(s, where, errors):
            valid.append((s, where))
    by_name = {s["name"]: s for s, _ in valid}
    host_owner = {}
    for s, where in valid:
        _rules_source(s, by_name, where, errors)
        for h in s.get("hosts", []):
            others = host_owner.setdefault(h, [])
            if not _may_share_host(s, [by_name[o] for o in others]):
                errors.append(f"{where}: host {h} is also in source {others[0]}; "
                              "each host belongs to one source, or to one attack and one benign source "
                              "on the same side of the split")
            others.append(s["name"])
    return errors


def _may_share_host(s, others):
    """Whether source s may list a host the sources `others` already list:
    one attack and one benign source recorded together (the attack lab's
    attacks and baseline), both in split test or both not, so a held-out
    application never reaches a training source through a shared host."""
    if not others:
        return True
    if len(others) > 1:
        return False
    o = others[0]
    return ({s["kind"], o["kind"]} == {"attack", "benign"}
            and (s["split"] == "test") == (o["split"] == "test"))


def main(argv):
    if len(argv) > 2 or (len(argv) == 2 and argv[1].startswith("-")):
        print("usage: check_manifest.py [MANIFEST]", file=sys.stderr)
        return 2
    path = pathlib.Path(argv[1]) if len(argv) == 2 else DEFAULT_MANIFEST
    try:
        doc = load(path)
    except OSError as e:
        print(f"cannot read {path}: {e.strerror}", file=sys.stderr)
        return 1
    except yaml.YAMLError as e:
        print(f"invalid YAML in {path}: {' '.join(str(e).split())}", file=sys.stderr)
        return 1
    errors = check(doc, str(path))
    for e in errors:
        print(e, file=sys.stderr)
    if errors:
        return 1
    print(f"{path}: {len(doc['sources'])} sources, valid")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
