"""Stage `bundle` (spec 10.2, contract C6 "The `bundle` stage"): the `.swm` artifact and its model card.

Reads `WORK/export/` (model and golden vectors), `WORK/calibrate/` (the
six thresholds), `WORK/evaluate/` (the evaluation) and the earlier stage
reports, and writes `WORK/bundle/<name>-<version>.swm` and `stage.json`
(with the bundle's digest). It refuses to write a bundle C6 does not allow:

- from a working tree with uncommitted changes (`source_commit` must name
  the code that ran);
- for the public line, when any training or validation source is not
  `public_model: true` (spec 10.5 rule 6);
- unless the golden check passed on x86-64 and on ARM64 for this export
  (`export`, `verify-vectors`), except with `allow_single_arch`, which
  only the CPU-only CI run uses, for a bundle that is never shipped;
- unless every check of C6 "What the engine checks on build" passes on the
  written bytes (`bundlecheck.check_bundle`, golden vectors included), and
  the model card has every required heading and no timestamp, host name or
  local path.

The archive is canonical (C6 "Tar layout", "Manifest"): the same four files
always give the same bytes and so the same digest.
"""

import hashlib
import io
import json
import re
import socket
import subprocess
import tarfile

from . import bundlecheck, data
from .export import architectures_verified
from .manifest import TRAINING
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage

REPO = TRAINING.parent
FORMAT = 1
CARD_HEADINGS = ("## Summary", "## Intended use", "## Training data", "## Evaluation", "## Thresholds",
                 "## Known weaknesses", "## Licence")
LICENCE = {"public": "Apache-2.0", "private": "LicenseRef-Shrike-private"}
REQUIRED_ARCHES = ("x86_64", "aarch64")


def dump_manifest(obj):
    """The manifest's bytes, exactly as C6 fixes them."""
    return (json.dumps(obj, sort_keys=True, indent=2, separators=(",", ": "), ensure_ascii=True) + "\n").encode()


def canonical_tar(files):
    """The ustar archive of (name, bytes) pairs, written as C6 "What the bundle stage writes" says."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, content in files:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            info.type = tarfile.REGTYPE
            tar.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def git(*args):
    p = subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True, check=False)
    if p.returncode != 0:
        raise StageError(f"git {' '.join(args)} failed: {p.stderr.strip()}")
    return p.stdout


CHAIN = ("ingest", "extract", "split", "augment", "train", "export", "calibrate", "evaluate")


def source_commit(work, allow_dirty=False, repo=REPO):
    """The commit every stage of the chain and this one ran from (C6 `source_commit`).

    Refuses a working tree with changes (untracked files included: an
    untracked module is imported but not committed), a stage that ran from
    a tree with changes or outside Git, and stages that ran from different
    commits, or from another commit than HEAD. allow_dirty: tests only.
    """
    from .stage import code_state

    here = code_state(repo)
    if allow_dirty:
        return here["commit"] or "0" * 40
    if here["commit"] is None:
        raise StageError(f"{repo} is not a Git checkout; the bundle's source_commit must name the code that ran")
    if here["dirty"]:
        status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True,
                                text=True, check=False).stdout
        raise StageError("the working tree has changes; the bundle's source_commit must name the code that "
                         "ran, so commit first:\n" + status[:1000])
    bad = []
    for stage in CHAIN:
        code = json.loads((work / stage / "stage.json").read_text(encoding="utf-8")).get("code") or {}
        if code.get("dirty", True) or code.get("commit") != here["commit"]:
            bad.append(f"{stage}: commit {code.get('commit')}, changes in the tree: {code.get('dirty', True)}")
    if bad:
        raise StageError(f"every stage must have run from the clean commit {here['commit']} (HEAD); rerun "
                         "these from it:\n" + "\n".join(bad))
    return here["commit"]


def training_sources(split_doc):
    out = set()
    for s in ("train", "validation"):
        out |= set(split_doc["report"]["splits"][s]["sources"])
    return sorted(out)


def check_line(manifest, split_doc):
    line = split_doc["report"]["line"]
    if line == "public":
        bad = [n for n in training_sources(split_doc) if not manifest.source(n).get("public_model")]
        if bad:
            raise StageError(f"public line, but these training sources are not public_model: {', '.join(bad)}")
    return line


_STAMP = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\b\d{8}T\d{6}Z?\b")
_PATH = re.compile(r"(?<![\w.])(/home/|/Users/|/root/|/tmp/|/var/|[A-Za-z]:\\)")


def card_errors(card, host=None):
    """C6 model card rules: the headings in order after the title, no timestamp, host name or local path."""
    errors = []
    lines = card.splitlines()
    if not lines or not lines[0].startswith("# "):
        errors.append("the card must start with a title line '# <name> <version>'")
    found = [line for line in lines if line.startswith("## ")]
    if [h for h in found if h in CARD_HEADINGS] != list(CARD_HEADINGS):
        errors.append(f"the card's headings must be, in order: {', '.join(CARD_HEADINGS)}")
    if _STAMP.search(card):
        errors.append(f"the card holds a timestamp: {_STAMP.search(card).group(0)!r}")
    if _PATH.search(card):
        errors.append(f"the card holds a local path: {_PATH.search(card).group(0)!r}")
    host = host or socket.gethostname()
    if host and len(host) > 2 and re.search(rf"\b{re.escape(host)}\b", card, re.IGNORECASE):
        errors.append("the card holds this machine's host name")
    return errors


def _pct(x, digits=2):
    return "n/a" if x is None else f"{100 * x:.{digits}f}%"


def model_card(m, manifest, split_doc, train_doc, export_doc, cal, ev):
    """MODEL_CARD.md from the stage reports (C6 "Model card")."""
    e = m["evaluation"]
    sources = training_sources(split_doc)
    lines = [f"# {m['name']} {m['version']}", ""]
    lines += ["## Summary", "",
              f"- Name: `{m['name']}`, version {m['version']}, model line `{m['line']}`.",
              f"- Bundle format {m['format']} (contract C6), normaliser version {m['normaliser_version']}, "
              f"prefilter version {m['prefilter_version']}.",
              f"- Source commit `{m['source_commit']}`; training data manifest SHA-256 "
              f"`{m['training_data_manifest_sha256']}`.",
              f"- {m['parameters']:,} parameters, 8-bit weights, ONNX opset {export_doc['report']['opset']}.",
              f"- Release gates (spec 11.3): **{'passed' if e['gates_passed'] else 'not passed'}**.", ""]
    lines += ["## Intended use", "",
              "The general attack classifier of the Shrike ML engine: tier 1, CPU, one score per field "
              "of a request (spec 9). Use it in detect mode first (the default, spec 9.4), add exceptions "
              "for what it flags wrongly on your site, and block only once the detections look right.", ""]
    lines += ["## Training data", ""]
    for n in sources:
        s = manifest.source(n)
        att = s.get("attribution") or "our own data (no attribution required)"
        lines.append(f"- `{n}` ({s['licence']}): {att}.")
    t = train_doc["report"]["train_data"]
    lines += ["", f"Training windows by class: " + ", ".join(f"{c} {n:,}" for c, n in t["rows_per_class"].items())
              + f"; attack requests without a known payload field left out: {t['attack_requests_skipped']}.",
              f"Training data manifest SHA-256: `{m['training_data_manifest_sha256']}`."]
    if m["line"] == "public":
        lines.append("This model belongs to the public line: it is trained only on public and synthetic data, "
                     "never on live traffic (spec 10.5 rule 6).")
    lines.append("")
    lines += ["## Evaluation", "",
              "Measured through the real engine at `medium` sensitivity on the test set (spec 10.4, 11.3).", "",
              "| Gate | Threshold | Measured | Result |", "| --- | --- | --- | --- |"]
    for g in ev["gates"]:
        lines.append(f"| {g['gate']} | {g['threshold']} | {g['measured']} | {g['result']} |")
    lines += ["", f"Test sets: {e['benign_requests']:,} benign requests, {e['attack_requests']:,} attack requests, "
              f"{e['evasion_requests']:,} evasion requests. Quantisation cost "
              f"{_pct(e['quantisation_detection_loss'])} detection at the medium block threshold. "
              "Attack values the prefilter clears never reach the model; they are counted by their own gate "
              "and left out of the detection rates."]
    lines += [""] + [f"- {g}" for g in ev["gaps"]] + [""]
    th = m["thresholds"]
    lines += ["## Thresholds", "",
              "Calibrated on the benign validation set at request level through the real engine (spec 9.4), "
              f"on {cal['benign_requests']:,} requests: rates below 1 in {cal['benign_requests']:,} cannot be "
              "measured on it, and those thresholds sit just above the highest benign score instead. "
              "The 95% upper bound is what the calibration set guarantees about each threshold's rate "
              "(Clopper-Pearson, two-sided).", "",
              "| Sensitivity | Detect | calibrated to | 95% upper bound | Block | calibrated to | 95% upper bound |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for sens in ("low", "medium", "high"):
        r, h = data.TARGET_RATES[sens], cal["how"][sens]
        lines.append(f"| `{sens}` | {th[sens]['detect']:.6f} | {_pct(r['detect'], 3)} "
                     f"| {_pct(h['detect']['upper_bound_95'], 3)} | {th[sens]['block']:.6f} "
                     f"| {_pct(r['block'], 3)} | {_pct(h['block']['upper_bound_95'], 3)} |")
    lines += ["", "To be plain about what these numbers mean (spec 9.4): at 0.01%, a site with a million requests "
              "a day would still see about a hundred false blocks a day from the general model alone. Exceptions, "
              "and later the site profile, bring that down for a specific site; this is why detect mode is the "
              "default.", ""]
    lines += ["## Known weaknesses", ""] + [f"- {w}" for w in ev["weaknesses"]] + [
        "- Only the first 4 and the last 4 windows of a field longer than 1,600 bytes are scored; the middle "
        "is not (spec 9.1).", ""]
    lines += ["## Licence", "",
              f"The model (weights and bundle) is licensed under {m['licence']}. It was trained on the sources "
              "listed under Training data; their attributions are carried here:", ""]
    for n in sources:
        att = manifest.source(n).get("attribution")
        if att:
            lines.append(f"- {att}")
    lines.append("")
    return "\n".join(lines)


def build(manifest, work, name, version, thresholds, evaluation, commit, card=None):
    """(bundle bytes, manifest dict) from the export and the given thresholds and evaluation."""
    sp = read_stage(work, "split", manifest)
    ex = read_stage(work, "export", manifest)
    line = check_line(manifest, sp)
    core = sp["report"]["shrike_core"]
    kinds = core["tokens"]["location_kinds"]
    tokens = {"vocabulary": core["tokens"]["vocabulary_size"], "sequence": core["tokens"]["sequence_length"],
              "location_class_base": core["tokens"]["location_class_base"],
              "location_class_count": core["tokens"]["location_class_count"],
              "padding": core["tokens"]["padding_token"]}
    if core.get("bundle_format", FORMAT) != FORMAT:  # format 2 (dev-docs/ml/field-aware-input.md)
        tokens.update(separator=core["tokens"]["separator_token"], name_slot=core["tokens"]["name_slot"])
    tokens["location_classes"] = {k: i for i, k in enumerate(kinds)}
    m = {
        "format": core.get("bundle_format", FORMAT),
        "name": name,
        "version": version,
        "line": line,
        "normaliser_version": core["normaliser_version"],
        "prefilter_version": core["prefilter_version"],
        "window": core["window"],
        "tokens": tokens,
        "classes": list(data.CLASSES),
        "thresholds": thresholds,
        "evaluation": evaluation,
        "training_data_manifest_sha256": manifest.sha256,
        "source_commit": commit,
        "parameters": ex["report"]["parameters"],
        "licence": LICENCE[line],
    }
    files = [("manifest.json", dump_manifest(m)),
             ("model.onnx", (work / "export" / "model.onnx").read_bytes()),
             ("vectors.jsonl", (work / "export" / "vectors.jsonl").read_bytes()),
             ("MODEL_CARD.md", (card if card is not None else f"# {name} {version}\n").encode())]
    return canonical_tar(files), m


def run(manifest, work, name="general", version="0.1.0", allow_single_arch=False, allow_dirty=False):
    sp = read_stage(work, "split", manifest)
    tr = read_stage(work, "train", manifest)
    ex = read_stage(work, "export", manifest)
    cal = read_stage(work, "calibrate", manifest)
    ev = read_stage(work, "evaluate", manifest)
    arches = architectures_verified(manifest, work)
    missing = [a for a in REQUIRED_ARCHES if a not in arches]
    if missing and not allow_single_arch:
        raise StageError(f"the golden check has not passed on {', '.join(missing)} for this export: run "
                         "`verify-vectors` there (C6, both architectures)")
    evaluation = dict(ev["report"]["evaluation"])
    evaluation["golden_check_architectures"] = sorted(arches)
    thresholds = cal["report"]["thresholds"]
    commit = source_commit(work, allow_dirty)
    _, m = build(manifest, work, name, version, thresholds, evaluation, commit)
    card = model_card(m, manifest, sp, tr, ex, cal["report"], ev["report"])
    errors = card_errors(card)
    if errors:
        raise StageError("the model card breaks C6:\n" + "\n".join(errors))
    data_bytes, m = build(manifest, work, name, version, thresholds, evaluation, commit, card)
    try:
        bundlecheck.check_bundle(data_bytes, golden=True)
    except bundlecheck.BundleError as e:
        raise StageError(f"the bundle fails the engine's checks: {e}") from None
    out = fresh_dir(work, "bundle")
    path = out / f"{name}-{version}.swm"
    path.write_bytes(data_bytes)
    report = {"file": path.name, "digest": "sha256:" + hashlib.sha256(data_bytes).hexdigest(),
              "bytes": len(data_bytes), "name": name, "version": version, "line": m["line"],
              "source_commit": m["source_commit"], "gates_passed": evaluation["gates_passed"],
              "golden_check_architectures": sorted(arches), "single_arch_allowed": bool(missing)}
    inputs = {f"{s}/stage.json": sha256_file(work / s / "stage.json")
              for s in ("split", "train", "export", "calibrate", "evaluate")}
    write_stage(work, "bundle", manifest, inputs, report)
    return report
