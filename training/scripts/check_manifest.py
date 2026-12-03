#!/usr/bin/env python3
"""Check training/data/manifest.yaml against its schema and rules.

Usage: python3 -I training/scripts/check_manifest.py [MANIFEST]

Exit codes: 0 valid, 1 invalid, 2 usage error. Errors go to stderr, one per
line, in the repository's message format (what failed, where, what to do).

The shape checks below mirror training/data/manifest.schema.json by hand,
so the only dependency is PyYAML; training/tests/test_check_manifest.py
fails if the two drift apart. The cross-field rules are documented in
training/data/README.md and are what the W10 pipeline relies on.
"""

import pathlib
import re
import sys

import yaml

DEFAULT_MANIFEST = pathlib.Path(__file__).resolve().parent.parent / "data" / "manifest.yaml"

VERSION = 1
TOP_FIELDS = {"version", "sources"}
SOURCE_REQUIRED = {
    "name", "description", "kind", "origin", "pin", "sha256", "licence",
    "licence_url", "attribution", "licence_review", "use", "live_traffic",
    "public_model",
}
SOURCE_OPTIONAL = {"paths", "generator", "targets", "split_hint", "storage", "max_age_days"}
GENERATOR_FIELDS = {"name", "origin", "pin", "licence", "licence_url"}
TARGET_FIELDS = {"name", "origin", "pin", "licence"}
REVIEW_FIELDS = {"outcome", "notes", "reviewed_at"}
KINDS = ("attack", "benign", "mixed")
OUTCOMES = ("cleared", "eval_only", "excluded")
USES = ("train", "eval_only")
SPLIT_HINTS = ("test",)

NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
URL_RE = re.compile(r"^https?://[^\s]+$")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
GITHUB_PREFIX = "https://github.com/"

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


def _is_bool(v):
    return isinstance(v, bool)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _keys(obj, allowed, required, where, errors):
    for k in sorted(set(obj) - allowed, key=str):
        errors.append(f"{where}: unknown key {k} (allowed: {', '.join(sorted(allowed))})")
    for k in sorted(required - set(obj)):
        errors.append(f"{where}: missing key {k}")


def _shape_generator(g, where, errors):
    if not isinstance(g, dict):
        errors.append(f"{where}: must be a mapping")
        return
    _keys(g, GENERATOR_FIELDS, GENERATOR_FIELDS, where, errors)
    for k in ("name", "pin", "licence"):
        if k in g and not _is_text(g[k]):
            errors.append(f"{where}.{k}: must be a non-empty string")
    for k in ("origin", "licence_url"):
        if k in g and not (isinstance(g[k], str) and URL_RE.match(g[k])):
            errors.append(f"{where}.{k}: must be an http(s) URL")


def _shape_targets(ts, where, errors):
    if not isinstance(ts, list) or not ts:
        errors.append(f"{where}: must be a non-empty list")
        return
    for i, t in enumerate(ts):
        w = f"{where}[{i}]"
        if not isinstance(t, dict):
            errors.append(f"{w}: must be a mapping")
            continue
        _keys(t, TARGET_FIELDS, TARGET_FIELDS, w, errors)
        if "name" in t and not (isinstance(t["name"], str) and NAME_RE.match(t["name"])):
            errors.append(f"{w}.name: must be a lowercase RFC 1123 label")
        if "origin" in t and not (isinstance(t["origin"], str) and URL_RE.match(t["origin"])):
            errors.append(f"{w}.origin: must be an http(s) URL")
        for k in ("pin", "licence"):
            if k in t and not _is_text(t[k]):
                errors.append(f"{w}.{k}: must be a non-empty string")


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
    if "origin" in s and not (s["origin"] == "local" or (isinstance(s["origin"], str) and URL_RE.match(s["origin"]))):
        bad("origin", "must be an http(s) URL or local")
    if "pin" in s and s["pin"] is not None and not _is_text(s["pin"]):
        bad("pin", "must be null or a non-empty string")
    if "paths" in s and not (isinstance(s["paths"], list) and s["paths"] and all(_is_text(p) for p in s["paths"])):
        bad("paths", "must be a non-empty list of non-empty strings")
    if "sha256" in s and s["sha256"] is not None and not (isinstance(s["sha256"], str) and SHA256_RE.match(s["sha256"])):
        bad("sha256", "must be null or 64 lowercase hex digits")
    if "licence" in s and not _is_text(s["licence"]):
        bad("licence", "must be a non-empty string (an SPDX id, unknown, own or private)")
    if "licence_url" in s and s["licence_url"] is not None and not (isinstance(s["licence_url"], str) and URL_RE.match(s["licence_url"])):
        bad("licence_url", "must be null or an http(s) URL")
    if "attribution" in s and s["attribution"] is not None and not _is_text(s["attribution"]):
        bad("attribution", "must be null or a non-empty string")
    if "generator" in s:
        _shape_generator(s["generator"], f"{where}: generator", errors)
    if "targets" in s:
        _shape_targets(s["targets"], f"{where}: targets", errors)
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
    if "use" in s and s["use"] not in USES:
        bad("use", f"must be one of {', '.join(USES)}")
    if "split_hint" in s and s["split_hint"] is not None and s["split_hint"] not in SPLIT_HINTS:
        bad("split_hint", f"must be null or one of {', '.join(SPLIT_HINTS)}")
    for k in ("live_traffic", "public_model"):
        if k in s and not _is_bool(s[k]):
            bad(k, "must be true or false")
    if "storage" in s and not _is_text(s["storage"]):
        bad("storage", "must be a non-empty string")
    if "max_age_days" in s and not (_is_int(s["max_age_days"]) and s["max_age_days"] >= 1):
        bad("max_age_days", "must be a whole number of days, at least 1")
    return len(errors) == before


def _rules_source(s, where, errors):
    """Cross-field rules for one source whose shape is valid."""
    outcome = s["licence_review"]["outcome"]
    live = s["live_traffic"]
    public = s["public_model"]
    use = s["use"]
    remote = s["origin"] != "local"

    if live:
        if public:
            errors.append(f"{where}: live_traffic sources must have public_model false (spec 10.5.6)")
        for k in ("storage", "max_age_days"):
            if k not in s:
                errors.append(f"{where}: live_traffic sources need {k} (spec 10.5.4)")
        if remote:
            errors.append(f"{where}: live_traffic sources must have origin local")
        if s["licence"] != LICENCE_PRIVATE:
            errors.append(f"{where}: live_traffic sources must have licence {LICENCE_PRIVATE}")
    else:
        for k in ("storage", "max_age_days"):
            if k in s:
                errors.append(f"{where}: {k} applies only to live_traffic sources; remove it")
        if s["licence"] == LICENCE_PRIVATE:
            errors.append(f"{where}: licence {LICENCE_PRIVATE} is only for live_traffic sources")

    if s["licence"] == LICENCE_UNKNOWN and use != "eval_only":
        errors.append(f"{where}: licence unknown requires use eval_only until the licence is cleared (spec 10.3)")
    if use == "train" and outcome != "cleared":
        errors.append(f"{where}: licence_review outcome {outcome} requires use eval_only")
    if public and use != "train":
        errors.append(f"{where}: public_model true requires use train")

    if remote:
        if s["pin"] is None:
            errors.append(f"{where}: public sources need a pin (commit SHA, tag or version)")
        elif s["origin"].startswith(GITHUB_PREFIX) and not COMMIT_RE.match(s["pin"]):
            errors.append(f"{where}: pin of a GitHub source must be a full 40-digit commit SHA")
        if s["licence_url"] is None:
            errors.append(f"{where}: public sources need licence_url")
        if use == "train" and s["attribution"] is None:
            errors.append(f"{where}: public sources used for training need attribution for the model card")
    else:
        if s["pin"] is not None:
            errors.append(f"{where}: pin applies only to public sources; pin a generator or targets instead")
        if "paths" in s:
            errors.append(f"{where}: paths applies only to public sources")

    pinned = ([s["generator"]] if "generator" in s else []) + list(s.get("targets", []))
    for p in pinned:
        if p["origin"].startswith(GITHUB_PREFIX) and not COMMIT_RE.match(p["pin"]):
            errors.append(f"{where}: pin of {p['name']} must be a full 40-digit commit SHA")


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
    for i, s in enumerate(sources or []):
        name = s.get("name") if isinstance(s, dict) else None
        where = f'{file}: source "{name}"' if isinstance(name, str) else f"{file}: sources[{i}]"
        if isinstance(name, str):
            if name in seen:
                errors.append(f"{where}: duplicate name (also sources[{seen[name]}]); names must be unique")
            else:
                seen[name] = i
        if _shape_source(s, where, errors):
            _rules_source(s, where, errors)
    return errors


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
