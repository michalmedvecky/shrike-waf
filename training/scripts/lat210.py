"""#210 latency (not for merge): ONNX Runtime inference time of the full-size model architecture (random weights,
int8 QDQ as export writes it, or a given model file) with the engine's session settings, MatMulNBits at the
default accuracy level (4, before) and at level 1 (pinned). Same ORT version as the engine (1.31.0); timed around
InferenceSession.run, one call per batch as the engine sends it; arms interleaved in blocks to share noise.
Usage: python lat210.py [MODEL.onnx]"""
import sys, time, json, pathlib
import numpy as np
import onnxruntime as ort
here = pathlib.Path(__file__).resolve()
if len(sys.argv) > 1:
    model = pathlib.Path(sys.argv[1]).read_bytes(); src = sys.argv[1]
else:
    sys.path.insert(0, str(here.parents[1] / "training") if (here.parents[1] / "training").exists() else ".")
    import torch
    from shrike_training import model as M
    torch.manual_seed(0); net = M.torch_model(); net.eval()
    model = M.onnx_model(M.folded_weights(net.state_dict()), quantised=True).SerializeToString(); src = "random weights"
try:
    flags = sorted(set(next(l for l in open("/proc/cpuinfo") if l.startswith(("flags", "Features"))).split(":")[1].split())
                   & {"avx2", "avx512f", "avx512_vnni", "avx_vnni", "asimd", "asimddp", "i8mm"})
except (OSError, StopIteration):
    flags = []
def sess(acc):
    o = ort.SessionOptions(); o.intra_op_num_threads = 1; o.inter_op_num_threads = 1
    o.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
    o.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    o.add_session_config_entry("session.load_model_format", "ONNX")
    if acc: o.add_session_config_entry("session.qdq_matmulnbits_accuracy_level", acc)
    o.add_session_config_entry("session.intra_op.allow_spinning", "0")
    return ort.InferenceSession(model, o, providers=["CPUExecutionProvider"])
rng = np.random.default_rng(0)
S = {"before": sess(None), "pinned": sess("1")}
out = {"model": src, "cpu": flags, "ort": ort.__version__}
for rows in (1, 8, 32):
    x = np.full((rows, 257), 272, np.int64)
    for i in range(rows):
        n = int(rng.integers(20, 257)); x[i, 0] = 256 + int(rng.integers(0, 14)); x[i, 1:1 + n] = rng.integers(0, 256, n)
    t = {k: [] for k in S}
    for s in S.values():
        for _ in range(50): s.run(None, {"tokens": x})
    reps = {1: 3000, 8: 1000, 32: 400}[rows]
    for block in range(20):
        for k, s in S.items():
            for _ in range(reps // 20):
                a = time.perf_counter(); s.run(None, {"tokens": x}); t[k].append(time.perf_counter() - a)
    out[f"b{rows}"] = {k: {"p50_us": round(float(np.percentile(v, 50)) * 1e6, 1), "p99_us": round(float(np.percentile(v, 99)) * 1e6, 1), "n": len(v)} for k, v in t.items()}
print("lat210", json.dumps(out), flush=True)
