"""The data manifest, as the pipeline sees it.

The pipeline loads training/data/manifest.yaml with the same loader and
rules as training/scripts/check_manifest.py and refuses an invalid one, so
every flag it reads has passed the checker. Flags are always looked up by
source name (spec 10.4): records carry only their source's name.
"""

import hashlib
import importlib.util
import pathlib

TRAINING = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = TRAINING / "data" / "manifest.yaml"


def _checker():
    spec = importlib.util.spec_from_file_location("check_manifest", TRAINING / "scripts" / "check_manifest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ManifestError(Exception):
    """The manifest is invalid, or a source is not allowed for a use."""


class Manifest:
    def __init__(self, path=DEFAULT_MANIFEST):
        self.path = pathlib.Path(path)
        cm = _checker()
        raw = self.path.read_bytes()
        self.sha256 = hashlib.sha256(raw).hexdigest()
        try:
            doc = cm.load(self.path)
        except cm.yaml.YAMLError as e:
            raise ManifestError(f"invalid YAML in {self.path}: {' '.join(str(e).split())}") from None
        errors = cm.check(doc, str(self.path))
        if errors:
            raise ManifestError("invalid manifest, run scripts/check manifest:\n" + "\n".join(errors))
        self.sources = {s["name"]: s for s in doc["sources"]}

    def source(self, name):
        """The entry of a source; refuses a name the manifest does not list."""
        s = self.sources.get(name)
        if s is None:
            raise ManifestError(f"source {name} is not in {self.path}; the pipeline reads only listed sources")
        return s

    def host_owner(self):
        """Host -> name of the benign or mixed source it belongs to (field
        hosts). Attack sources are left out: the manifest lets an attack and
        a benign source of one recording share a host (the attack lab), and
        their adapter divides events by its ground truth, not by this map."""
        return {h: s["name"] for s in self.sources.values() if s["kind"] != "attack"
                for h in s.get("hosts", [])}
