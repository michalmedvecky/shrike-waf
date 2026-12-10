"""The pins that must change together: both training lock files, and ONNX Runtime everywhere.

requirements.lock (CPU) and requirements-gpu.lock (the DGX Spark) pin the
same versions of every package but PyTorch's build; ONNX Runtime is the
version the engine loads (crates/engine-ml/build.rs, scripts/fetch-onnxruntime),
the one export uses for the golden vectors (export.ORT_VERSION) and the one
the bundle fixtures were made with (testdata/model-bundle/requirements.lock).
Run: scripts/check pipeline.
"""

import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "training"))

SHARED = ("onnx", "onnxruntime", "numpy", "pyyaml", "protobuf", "torch")


def pins(path):
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+)==([^ ;\\]+)", line)
        if m:
            out.setdefault(m.group(1).lower(), set()).add(m.group(2).split("+")[0])
    return out


class Locks(unittest.TestCase):
    def test_cpu_and_gpu_locks_agree(self):
        cpu = pins(ROOT / "training" / "requirements.lock")
        gpu = pins(ROOT / "training" / "requirements-gpu.lock")
        for name in SHARED:
            self.assertIn(name, cpu, name)
            self.assertEqual(cpu[name], gpu.get(name), name)

    def test_onnxruntime_pins_agree(self):
        from shrike_training import export  # noqa: E402  (no shrike_core needed at import)

        want = export.ORT_VERSION
        self.assertEqual(pins(ROOT / "training" / "requirements.lock")["onnxruntime"], {want})
        self.assertEqual(pins(ROOT / "training" / "requirements-gpu.lock")["onnxruntime"], {want})
        self.assertEqual(pins(ROOT / "testdata" / "model-bundle" / "requirements.lock")["onnxruntime"], {want})
        build = (ROOT / "crates" / "engine-ml" / "build.rs").read_text(encoding="utf-8")
        self.assertIn(f'const VERSION: &str = "{want}";', build)
        fetch = (ROOT / "scripts" / "fetch-onnxruntime").read_text(encoding="utf-8")
        self.assertIn(f"\nVERSION={want}\n", fetch)


if __name__ == "__main__":
    unittest.main()
