"""Declared inputs and outputs of each stage (spec 10.2).

Each stage writes into its own directory under the work directory and ends
by writing `stage.json` there: the manifest's hash, the hashes of what it
read, and the hash of every file it wrote. A stage refuses to start when the
stage before it has no `stage.json`, when one of that stage's files no
longer matches its hash, when a stage it was built from ran again since
(the recorded hash of that stage's `stage.json` differs), or when the
manifest changed in between, so flags and inputs never change under a run.
What each stage reads and writes is listed in training/README.md.

`stage.json` also records the code the stage ran from (`code`: the Git
commit of the repository and whether the working tree had changes, untracked
files included), so `bundle` can name the commit every stage of the chain
ran from, and refuse a chain that ran from different or uncommitted code.
"""

import hashlib
import json
import pathlib
import shutil
import subprocess

REPO = pathlib.Path(__file__).resolve().parents[2]


def code_state(repo=REPO):
    """{"commit": HEAD or None, "dirty": changes in the tree, untracked files included}."""
    def git(*args):
        p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
        return p.stdout if p.returncode == 0 else None

    head = git("rev-parse", "HEAD")
    status = git("status", "--porcelain")
    if head is None or status is None:
        return {"commit": None, "dirty": True}
    return {"commit": head.strip(), "dirty": bool(status.strip())}


class StageError(Exception):
    """A stage's inputs are missing, stale or do not match their hashes."""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fresh_dir(work, stage):
    """Empties and returns the stage's output directory."""
    d = work / stage
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    return d


def write_stage(work, stage, manifest, inputs, report):
    """Records the stage's inputs and the hash of every file it wrote."""
    d = work / stage
    outputs = {p.name: sha256_file(p) for p in sorted(d.iterdir()) if p.name != "stage.json"}
    doc = {
        "stage": stage,
        "manifest": str(manifest.path),
        "manifest_sha256": manifest.sha256,
        "inputs": inputs,
        "outputs": outputs,
        "report": report,
        "code": code_state(),
    }
    (d / "stage.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def read_stage(work, stage, manifest):
    """Loads a finished stage and verifies its outputs and manifest hash."""
    d = work / stage
    path = d / "stage.json"
    if not path.is_file():
        raise StageError(f"{path} is missing: run the {stage} stage first")
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("manifest_sha256") != manifest.sha256:
        raise StageError(
            f"{manifest.path} changed since the {stage} stage ran; its flags decide what each "
            "source may be used for, so rerun from ingest"
        )
    on_disk = {p.name for p in d.iterdir() if p.name != "stage.json"}
    if on_disk != set(doc["outputs"]):
        raise StageError(f"{d}: files differ from what stage.json lists; rerun the {stage} stage")
    for name, digest in doc["outputs"].items():
        if sha256_file(d / name) != digest:
            raise StageError(f"{d / name} does not match its hash in stage.json; rerun the {stage} stage")
    for rel, digest in doc["inputs"].items():
        if rel.endswith("/stage.json") and (not (work / rel).is_file() or sha256_file(work / rel) != digest):
            raise StageError(f"{work / rel} changed since the {stage} stage ran; rerun the stages after {rel.split('/')[0]}")
    return doc
