"""Regenerate the fixtures in training/tests/manifests/.

Usage: python3 -I -B training/tests/make_fixtures.py

valid.yaml is BASE below. Every other fixture is BASE with one change that
breaks exactly one rule of check_manifest.py (FIXTURES). After a schema
change, edit BASE and FIXTURES, rerun this script and commit the result;
test_check_manifest.py checks that each fixture still fails only its rule.
"""

import copy
import glob
import os

import yaml

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "manifests")
SHA = "0123456789abcdef0123456789abcdef01234567"
SHA2 = "89abcdef0123456789abcdef0123456789abcdef"
GH = "https://github.com/example/"

def review(outcome="cleared"):
    return {"outcome": outcome, "notes": "Example review.", "reviewed_at": "2026-12-03"}

BASE = [
    {"name": "example-git", "description": "A public payload list pinned by commit.", "kind": "attack",
     "origin": GH + "payloads", "pin": SHA, "paths": ["lists/*.txt"], "licence": "MIT",
     "licence_url": GH + "payloads/blob/" + SHA + "/LICENSE", "attribution": "Example payloads, MIT License",
     "licence_review": review(), "split": "auto", "live_traffic": False, "public_model": True},
    {"name": "example-download", "description": "A research dataset without version control.", "kind": "mixed",
     "origin": "https://example.org/dataset/", "pin": "2010 release", "sha256": None, "licence": "unknown",
     "licence_url": "https://example.org/dataset/", "attribution": None,
     "licence_review": review("eval_only"), "split": "test", "live_traffic": False, "public_model": False,
     "expected_requests": 1000},
    {"name": "example-corpus", "description": "A permissive text corpus.", "kind": "benign",
     "origin": GH + "corpus", "pin": SHA2, "licence": "CC-BY-4.0",
     "licence_url": GH + "corpus/blob/" + SHA2 + "/LICENSE", "attribution": "Example corpus, CC BY 4.0",
     "licence_review": review(), "split": "auto", "live_traffic": False, "public_model": True,
     "expected_requests": 5000},
    {"name": "example-derived", "description": "Recorded locally with a tool against an app.", "kind": "benign",
     "origin": "local", "pin": None, "licence": "own", "licence_url": None, "attribution": None,
     "generators": [{"name": "tool", "origin": GH + "tool", "pin": SHA, "licence": "MIT",
                     "licence_url": GH + "tool/blob/" + SHA + "/LICENSE"}],
     "targets": [{"name": "app", "origin": GH + "app", "pin": SHA2, "licence": "MIT"}],
     "inputs": ["example-corpus"], "hosts": ["app.lab.test"],
     "licence_review": review(), "split": "auto", "live_traffic": False, "public_model": True,
     "expected_requests": 1000},
    {"name": "example-lab-attack", "description": "Attacks recorded with example-derived's baseline.", "kind": "attack",
     "origin": "local", "pin": None, "licence": "own", "licence_url": None, "attribution": None,
     "hosts": ["app.lab.test"], "runs": [{"run": "20261211T115127Z", "lab_commit": SHA}],
     "licence_review": review(), "split": "auto", "live_traffic": False, "public_model": True},
    {"name": "example-live", "description": "Live capture from the operator's own sites.", "kind": "mixed",
     "origin": "local", "pin": None, "licence": "private", "licence_url": None, "attribution": None,
     "licence_review": review(), "split": "auto", "live_traffic": True, "public_model": False,
     "expected_requests": 100, "storage": "Encrypted volume", "max_age_days": 180},
    {"name": "example-transfer", "description": "An unlabelled benign set for a teacher's targets.", "kind": "benign",
     "origin": "https://example.org/benign.zip", "pin": "2024 release", "sha256": None, "licence": "Apache-2.0",
     "licence_url": GH + "benign/blob/" + SHA + "/LICENSE", "attribution": "Example benign set, Apache-2.0",
     "licence_review": review(), "split": "transfer", "live_traffic": False, "public_model": False,
     "expected_requests": 100},
    {"name": "example-excluded", "description": "A source the pipeline never reads.", "kind": "attack",
     "origin": GH + "excluded", "pin": SHA, "licence": "GPL-2.0-or-later",
     "licence_url": GH + "excluded/blob/" + SHA + "/LICENSE", "attribution": None,
     "licence_review": review("excluded"), "split": "none", "live_traffic": False, "public_model": False},
]

def src(doc, name):
    return next(s for s in doc["sources"] if s["name"] == name)

def setk(name, **kw):
    def f(doc):
        s = src(doc, name)
        for k, v in kw.items():
            if v is DEL:
                s.pop(k)
            else:
                s[k] = v
    return f

DEL = object()

def chain(*fs):
    def f(doc):
        for g in fs:
            g(doc)
    return f

def set_first(name, idx, key, val):
    def f(doc):
        src(doc, name)[idx][0][key] = val
    return f

def outcome(name, o):
    def f(doc):
        src(doc, name)["licence_review"]["outcome"] = o
    return f

def dup(doc):
    doc["sources"].append(copy.deepcopy(src(doc, "example-git")))

def top(key, val):
    def f(doc):
        doc[key] = val
    return f

# File name -> (comment written at the top of the file, change to BASE).
FIXTURES = {
    "duplicate-name": ("Two sources share a name.", dup),
    "live-public-model": ("Live traffic marked for the public model.", setk("example-live", public_model=True)),
    "live-missing-storage": ("Live traffic without storage.", setk("example-live", storage=DEL)),
    "live-missing-max-age": ("Live traffic without max_age_days.", setk("example-live", max_age_days=DEL)),
    "live-remote-origin": ("Live traffic with a public origin.",
        setk("example-live", origin="https://example.org/live", pin="v1", sha256=None,
             licence_url="https://example.org/live", attribution="Example")),
    "live-not-private": ("Live traffic with a licence other than private.", setk("example-live", licence="own")),
    "storage-not-live": ("storage on a source that is not live.", setk("example-derived", storage="Somewhere")),
    "max-age-not-live": ("max_age_days on a source that is not live.", setk("example-derived", max_age_days=30)),
    "private-not-live": ("licence private on a source that is not live.", setk("example-derived", licence="private")),
    "unknown-licence-auto": ("Unknown licence in split auto.",
        chain(setk("example-download", split="auto", attribution="Example dataset"), outcome("example-download", "cleared"))),
    "eval-only-outcome-auto": ("Review outcome eval_only but split auto.", outcome("example-corpus", "eval_only")),
    "proposed-outcome-auto": ("Review outcome proposed but split auto.", outcome("example-corpus", "proposed")),
    "excluded-not-none": ("Excluded source in split test.", setk("example-excluded", split="test")),
    "public-model-not-auto": ("public_model true outside split auto.", setk("example-git", split="test")),
    "transfer-not-benign": ("A transfer source that is not benign.", setk("example-transfer", kind="mixed")),
    "unknown-licence-transfer": ("Unknown licence in split transfer.", setk("example-transfer", licence="unknown")),
    "transfer-missing-attribution": ("Public transfer source without attribution.",
        setk("example-transfer", attribution=None)),
    "public-missing-pin": ("Public source without a pin.", setk("example-git", pin=None, paths=DEL)),
    "public-missing-licence-url": ("Public source without licence_url.", setk("example-git", licence_url=None)),
    "github-http-origin": ("GitHub origin over http.", setk("example-git", origin="http://github.com/example/payloads")),
    "github-branch-pin": ("GitHub source pinned by a branch name.",
        setk("example-git", pin="main", paths=DEL, licence_url=GH + "payloads/blob/main/LICENSE")),
    "github-licence-url-unpinned": ("GitHub licence_url not at the pinned commit.",
        setk("example-git", licence_url=GH + "payloads/blob/main/LICENSE")),
    "missing-attribution": ("Public source that may be trained on, without attribution.",
        setk("example-corpus", attribution=None)),
    "local-with-pin": ("Local source with a pin.", setk("example-derived", pin="v1")),
    "paths-without-commit": ("paths on a download without a commit pin.", setk("example-download", paths=["data/*"])),
    "sha256-with-commit": ("sha256 on a source pinned by commit.", setk("example-corpus", sha256=None)),
    "download-missing-sha256": ("Download without a commit pin and without sha256.", setk("example-download", sha256=DEL)),
    "generator-http-origin": ("Generator with an http GitHub origin.",
        set_first("example-derived", "generators", "origin", "http://github.com/example/tool")),
    "generator-branch-pin": ("Generator pinned by a branch name.",
        chain(set_first("example-derived", "generators", "pin", "main"),
              set_first("example-derived", "generators", "licence_url", GH + "tool/blob/main/LICENSE"))),
    "target-tag-pin": ("Target pinned by a tag.", set_first("example-derived", "targets", "pin", "v1.0")),
    "generator-licence-url-unpinned": ("Generator licence_url not at its pinned commit.",
        set_first("example-derived", "generators", "licence_url", GH + "tool/blob/main/LICENSE")),
    "input-self": ("A source listing itself as input.", setk("example-derived", inputs=["example-derived"])),
    "input-unknown": ("An input that is not in the manifest.", setk("example-derived", inputs=["example-missing"])),
    "input-split-less-restrictive": ("Split auto with an input in split test.",
        setk("example-derived", inputs=["example-download"], public_model=False)),
    "input-not-public": ("public_model true with an input that has public_model false.",
        setk("example-corpus", public_model=False)),
    "input-live-not-live": ("A source derived from live traffic that is not marked live.",
        setk("example-derived", inputs=["example-live"], public_model=False)),
    "inputs-on-public-source": ("inputs on a public source.", setk("example-git", inputs=["example-corpus"])),
    "hosts-on-public-source": ("hosts on a public source.", setk("example-git", hosts=["x.lab.test"])),
    "host-in-two-sources": ("One host in two sources.", setk("example-live", hosts=["app.lab.test"])),
    "host-train-and-test": ("One host in an attack source in split test and a benign one in split auto.",
        setk("example-lab-attack", split="test", public_model=False)),
    "runs-on-public-source": ("runs on a public source.",
        setk("example-git", runs=[{"run": "20261211T115127Z", "lab_commit": SHA}])),
    "runs-bad-commit": ("A run whose lab_commit is not a full commit SHA.",
        setk("example-lab-attack", runs=[{"run": "20261211T115127Z", "lab_commit": "6bac2cf"}])),
    "runs-bad-stamp": ("A run whose id is not a run stamp.",
        setk("example-lab-attack", runs=[{"run": "yesterday", "lab_commit": SHA}])),
    "expected-requests-missing": ("Benign source without expected_requests.", setk("example-corpus", expected_requests=DEL)),
    "expected-requests-on-attack": ("expected_requests on an attack source.", setk("example-git", expected_requests=10)),
    "unknown-key": ("A key the schema does not know.", setk("example-git", use="train")),
    "bad-enum": ("A value outside an enum.", setk("example-git", split="train")),
    "version-2": ("A manifest version the checker does not know.", top("version", 2)),
    "empty-sources": ("No sources.", top("sources", [])),
    "max-age-zero": ("max_age_days below 1.", setk("example-live", max_age_days=0)),
}

def dump(path, comment, doc):
    with open(path, "w") as f:
        f.write(f"# {comment}\n")
        yaml.safe_dump(doc, f, sort_keys=False, width=100, allow_unicode=True)

for p in glob.glob(os.path.join(OUT, "*.yaml")):
    os.remove(p)
base = {"version": 1, "sources": BASE}
dump(os.path.join(OUT, "valid.yaml"), "Valid. Every other file here breaks exactly one rule.", copy.deepcopy(base))
for name, (comment, fn) in FIXTURES.items():
    doc = copy.deepcopy(base)
    fn(doc)
    dump(os.path.join(OUT, name + ".yaml"), comment, doc)
# A duplicate key cannot be produced by a YAML dumper.
with open(os.path.join(OUT, "valid.yaml")) as f:
    text = f.read()
text = text.replace("  split: auto\n", "  split: auto\n  split: test\n", 1)
with open(os.path.join(OUT, "duplicate-key.yaml"), "w") as f:
    f.write(text.replace("# Valid. Every other file here breaks exactly one rule.", "# The same key twice in one source.", 1))
print(len(FIXTURES) + 2, "fixtures")
