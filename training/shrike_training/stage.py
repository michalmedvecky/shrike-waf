"""Declared inputs and outputs of each stage (spec 10.2).

Each stage writes into its own directory under the work directory and ends
by writing `stage.json` there: the manifest's hash, the hashes of what it
read, and the hash of every file it wrote. A stage refuses to start when the
stage before it has no `stage.json`, when one of that stage's files no
longer matches its hash, or when the manifest changed in between, so flags
can never change under a run.
"""

import hashlib
import json
import shutil

# Stage -> (what it reads, what it writes), relative to the work directory
# (RAW is the --raw directory). Shown by `python3 -m shrike_training stages`.
STAGES = {
    "ingest": (
        ["training/data/manifest.yaml", "RAW/recordings/benign/<run>/", "RAW/sources/<source>/"],
        ["ingest/<source>.jsonl.gz", "ingest/stage.json"],
    ),
    "extract": (
        ["ingest/stage.json", "ingest/<source>.jsonl.gz"],
        ["extract/<source>.jsonl.gz", "extract/stage.json"],
    ),
    "split": (
        ["extract/stage.json", "extract/<source>.jsonl.gz"],
        ["split/train.jsonl.gz", "split/validation.jsonl.gz", "split/test.jsonl.gz", "split/stage.json"],
    ),
}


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
    return doc
