"""Write training/data/nuclei-template-paths.tsv from a nuclei-templates checkout (issue #157).

    python scripts/nuclei_template_paths.py /path/to/nuclei-templates > data/nuclei-template-paths.tsv

The checkout must be at the commit the attack lab pins (labs/attack/tools/Dockerfile); the script refuses another
one. It reads the http/ templates a tag run of the attack-lab driver can select (a tag of
labs/attack/driver/drive.py NUCLEI_TAGS, not ignored by nuclei's default ignore list) and writes, per template,
its id, the tag runs that select it, the classes its tags name (shrike_training.labels.nuclei_classes) and the
paths it requests, each up to its first `?`, with every `{{...}}` variable written as `{{}}`. Only paths are
kept: the query, the headers and the body of a template are not copied. labels.nuclei_label matches a recorded request's path against these
patterns to find the templates that could have sent it.
"""

import pathlib
import re
import subprocess
import sys

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from shrike_training import labels  # noqa: E402

PIN = "06e2a782a9a17331248f1d5b970e155b825213df"
IGNORED_TAGS = {"dos", "local", "fuzz", "bruteforce", "txt-service"}  # nuclei's default .nuclei-ignore at the pin
RAW_LINE = re.compile(r"^\s*([A-Z]+)\s+(\S+)\s+HTTP/", re.M)
VARIABLE = re.compile(r"\{\{.*?\}\}")
BASE = re.compile(r"^\{\{(?:BaseURL|RootURL)\}\}|^\{\{Hostname\}\}|^https?://\{\{Hostname\}\}")


def _paths(blocks):
    for b in blocks or []:
        if not isinstance(b, dict):
            continue
        for p in b.get("path") or []:
            yield str(p)
        for raw in b.get("raw") or []:
            yield from (m.group(2) for m in RAW_LINE.finditer(str(raw)))


def _pattern(p):
    p = BASE.sub("", p.strip())
    if p.startswith("http://") or p.startswith("https://"):
        return None  # another host
    p = p.split("?", 1)[0].split("#", 1)[0]
    p = VARIABLE.sub("{{}}", p)
    if not p.startswith("/"):
        p = "/" + p if not p.startswith("{{}}") else p
    return p if "\t" not in p and "\n" not in p else None


def main(root):
    root = pathlib.Path(root)
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != PIN:
        sys.exit(f"{root} is at {head or 'no commit'}, not the pinned {PIN}")
    print(f"# Request paths of nuclei-templates {PIN}, http/ templates a tag run of the attack-lab driver selects.")
    print("# nuclei-templates: Copyright (c) 2025 ProjectDiscovery, Inc., MIT License: "
          f"https://github.com/projectdiscovery/nuclei-templates/blob/{PIN}/LICENSE.md")
    print("# Written by training/scripts/nuclei_template_paths.py; columns: template id, runs, classes, path patterns.")
    selectable = set(labels.NUCLEI_TAG_CLASSES)
    for path in sorted((root / "http").rglob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        tags = doc.get("info", {}).get("tags") or ""
        tags = {t.strip() for t in (tags.split(",") if isinstance(tags, str) else tags)}
        if not tags & selectable or tags & IGNORED_TAGS:
            continue
        pats = sorted({q for q in (_pattern(p) for p in _paths(doc.get("http") or doc.get("requests"))) if q})
        if pats:
            runs = [c for c, ts in labels.NUCLEI_TAGS.items() if tags & set(ts.split(","))]
            print("\t".join([str(doc.get("id", path.stem)), ",".join(runs), ",".join(labels.nuclei_classes(tags)),
                             *pats]))


if __name__ == "__main__":
    main(sys.argv[1])
