"""The tier 1 model of spec 9.2, in PyTorch, and its ONNX graph (contract C6).

Architecture (spec 9.2 baseline): a byte embedding of width 64, a 1x1
convolution to 128 channels, four residual blocks of depthwise-separable
one-dimensional convolutions (kernel 7, dilations 1, 2, 4, 8), global max
and mean pooling over the positions that are not padding, one hidden layer
of 128 and the output layer of 8 classes, with the softmax in the graph.

Each block is `x = relu(x + bn_b(pointwise(relu(bn_a(depthwise(x))))))`.
Batch normalisation is folded into the convolutions before export, so the
graph has no batch statistics and a row's output depends on that row only
(C6, "The model").

`train --width` sets the channels and the hidden units together to another
value of WIDTHS, for experiments only (issue #291); the width is recorded
in config.json and every checkpoint, and the ONNX graph reads it from the
weights. Tokens, inputs and outputs are the same at every width.

The ONNX graph is written here node by node with `onnx.helper` rather than
by `torch.onnx.export`: the graph is small, its opset, IR version and node
set are then exactly what C6 allows (opset 17, default domain only, no
functions, no control flow), and the bytes do not depend on the exporter's
version. `onnx_model` runs the ONNX checker; that the graph reproduces the
PyTorch model is checked by a test on random weights (tests-pipeline,
`test_graph_matches_pytorch`) and by `export` on the trained weights.

Quantisation (spec 9.2 "8-bit quantised", C6): the weights of every `Conv`
and `MatMul` and the embedding table are stored as int8, symmetric, one
scale per output channel (per row for the embedding), and dequantised in
the graph by `DequantizeLinear` (the QDQ form). Activations stay float,
which C6 allows; the integer weights fix the model's size, and float
activations make the outputs agree closely between x86-64 and ARM64, which
the golden vectors need (C6, "Both architectures").
"""

import numpy as np

# Contract C6 "Tokens" and spec 9.2.
VOCABULARY = 273
SEQUENCE = 257
PADDING = 272
CLASSES = ("benign", "sqli", "xss", "cmdi", "traversal", "ssti", "xxe", "other_attack")
# Spec 9.2 baseline.
EMBEDDING = 64
CHANNELS = 128
KERNEL = 7
DILATIONS = (1, 2, 4, 8)
HIDDEN = 128
# Widths (channels and hidden units) a run may set instead of the baseline,
# for experiments only (issue #291): smaller students for the latency gate.
WIDTHS = (64, 80, 96, 112, 128)
MAX_PARAMETERS = 3_000_000
# C6: one explicit opset from 17 to 21. 17 is the lowest, which every
# ONNX Runtime the engine could pin supports.
OPSET = 17
IR_VERSION = 8
BN_EPS = 1e-5
# Added to padding positions before max pooling, so they never win.
MASK_PENALTY = 1e4


def config(width=None):
    """The architecture's hyperparameters, recorded with every checkpoint.

    width: None for the spec 9.2 baseline (CHANNELS and HIDDEN), or one of WIDTHS, which sets both the
    channels and the hidden units. Everything else (tokens, inputs, outputs) is the same at every width."""
    if width is not None and width not in WIDTHS:
        raise ValueError(f"width must be one of {WIDTHS}, not {width!r}")
    return {"vocabulary": VOCABULARY, "sequence": SEQUENCE, "padding": PADDING, "classes": list(CLASSES),
            "embedding": EMBEDDING, "channels": CHANNELS if width is None else width, "kernel": KERNEL,
            "dilations": list(DILATIONS), "hidden": HIDDEN if width is None else width}


def check_config(cfg):
    """cfg if it is this architecture at one of its widths; ValueError otherwise."""
    width = cfg.get("channels") if isinstance(cfg, dict) else None
    if width in WIDTHS and cfg == config(width):
        return cfg
    raise ValueError("the configuration is not this architecture at one of its widths")


def torch_model(cfg=None):
    """A new PyTorch model of cfg (default: config()); torch is imported here only: the other stages do not
    need it. The model keeps its configuration as `.config`."""
    import torch
    from torch import nn
    cfg = check_config(config() if cfg is None else cfg)
    channels, hidden_units = cfg["channels"], cfg["hidden"]

    def _pointwise(conv, x):
        # conv(x) for a 1x1 Conv1d, as a matrix product on CPU: PyTorch
        # runs 1x1 convolutions through NNPACK on some CPUs, many times slower.
        if x.is_cuda:
            return conv(x)
        return torch.matmul(conv.weight[:, :, 0], x) + conv.bias.view(1, -1, 1)

    class Block(nn.Module):
        def __init__(self, dilation):
            super().__init__()
            self.depthwise = nn.Conv1d(channels, channels, KERNEL, padding=dilation * (KERNEL // 2),
                                       dilation=dilation, groups=channels)
            self.bn_a = nn.BatchNorm1d(channels, eps=BN_EPS)
            self.pointwise = nn.Conv1d(channels, channels, 1)
            self.bn_b = nn.BatchNorm1d(channels, eps=BN_EPS)

        def _depthwise(self, x):
            # The same cross-correlation as self.depthwise(x), written as
            # one multiply-add per kernel tap: PyTorch's grouped, dilated
            # Conv1d is very slow on CPU (backward especially), and the CI
            # run trains on CPU. On a GPU the native kernel is the fast one.
            # The ONNX graph uses a grouped Conv.
            if x.is_cuda:
                return self.depthwise(x)
            d, length = self.depthwise.dilation[0], x.shape[2]
            xp = torch.nn.functional.pad(x, (d * (KERNEL // 2), d * (KERNEL // 2)))
            w = self.depthwise.weight[:, 0, :]
            y = self.depthwise.bias.view(1, -1, 1)
            for k in range(KERNEL):
                y = y + xp[:, :, k * d:k * d + length] * w[:, k].view(1, -1, 1)
            return y

        def forward(self, x):
            h = torch.relu(self.bn_a(self._depthwise(x)))
            return torch.relu(x + self.bn_b(_pointwise(self.pointwise, h)))

    class Model(nn.Module):
        def __init__(self):
            super().__init__()
            self.config = cfg
            self.embedding = nn.Embedding(VOCABULARY, EMBEDDING)
            self.project = nn.Conv1d(EMBEDDING, channels, 1)
            self.blocks = nn.ModuleList(Block(d) for d in DILATIONS)
            self.hidden = nn.Linear(2 * channels, hidden_units)
            self.out = nn.Linear(hidden_units, len(CLASSES))

        def logits(self, tokens):
            mask = (tokens != PADDING).unsqueeze(1).to(torch.float32)  # [B, 1, L]
            x = _pointwise(self.project, self.embedding(tokens).transpose(1, 2))  # [B, C, L]
            for b in self.blocks:
                x = b(x)
            top = (x + (mask - 1.0) * MASK_PENALTY).amax(dim=2)
            mean = (x * mask).sum(dim=2) / mask.sum(dim=2)
            return self.out(torch.relu(self.hidden(torch.cat([top, mean], dim=1))))

        def forward(self, tokens):
            return torch.softmax(self.logits(tokens), dim=1)

    return Model()


def parameters(model):
    return sum(p.numel() for p in model.parameters())


def _fold(conv_w, conv_b, bn):
    """Weights and bias of a convolution followed by batch normalisation, as one convolution."""
    scale = bn["weight"] / np.sqrt(bn["running_var"] + BN_EPS)
    w = conv_w * scale.reshape(-1, *([1] * (conv_w.ndim - 1)))
    b = (conv_b - bn["running_mean"]) * scale + bn["bias"]
    return w.astype(np.float32), b.astype(np.float32)


def folded_weights(state):
    """Float32 numpy arrays of a state dict, with batch normalisation folded in."""
    s = {k: v.detach().cpu().numpy().astype(np.float64) if hasattr(v, "detach") else np.asarray(v, np.float64)
         for k, v in state.items()}

    def bn(prefix):
        return {k: s[f"{prefix}.{k}"] for k in ("weight", "bias", "running_mean", "running_var")}

    w = {"embedding": s["embedding.weight"].astype(np.float32),
         "project.w": s["project.weight"].astype(np.float32), "project.b": s["project.bias"].astype(np.float32)}
    for i in range(len(DILATIONS)):
        p = f"blocks.{i}"
        w[f"{p}.dw.w"], w[f"{p}.dw.b"] = _fold(s[f"{p}.depthwise.weight"], s[f"{p}.depthwise.bias"], bn(f"{p}.bn_a"))
        w[f"{p}.pw.w"], w[f"{p}.pw.b"] = _fold(s[f"{p}.pointwise.weight"], s[f"{p}.pointwise.bias"], bn(f"{p}.bn_b"))
    # MatMul takes [in, out]; nn.Linear stores [out, in].
    w["hidden.w"] = s["hidden.weight"].T.astype(np.float32).copy()
    w["hidden.b"] = s["hidden.bias"].astype(np.float32)
    w["out.w"] = s["out.weight"].T.astype(np.float32).copy()
    w["out.b"] = s["out.bias"].astype(np.float32)
    return w


def quantise(w, axis):
    """Symmetric int8 per channel along axis: (int8 values, float32 scales)."""
    other = tuple(i for i in range(w.ndim) if i != axis)
    peak = np.abs(w).max(axis=other) if other else np.abs(w)
    scale = np.where(peak > 0, peak / 127.0, 1.0).astype(np.float32)
    shape = [1] * w.ndim
    shape[axis] = -1
    q = np.clip(np.rint(w / scale.reshape(shape)), -127, 127).astype(np.int8)
    return q, scale


def onnx_model(weights, quantised):
    """The ModelProto of the folded weights; int8 QDQ weights when quantised."""
    import onnx
    from onnx import TensorProto, helper, numpy_helper

    nodes, inits = [], []
    channels = weights["project.w"].shape[0]  # the width the weights were trained at

    def const(name, array):
        inits.append(numpy_helper.from_array(np.ascontiguousarray(array), name))
        return name

    def weight(name, array, axis):
        """A weight input: the float initializer, or int8 + scale + DequantizeLinear."""
        if not quantised:
            return const(name, array)
        q, scale = quantise(array, axis)
        const(name + ".q", q)
        const(name + ".scale", scale)
        const(name + ".zero", np.zeros(scale.shape, np.int8))
        nodes.append(helper.make_node("DequantizeLinear", [name + ".q", name + ".scale", name + ".zero"], [name],
                                      axis=axis, name=name + "/dq"))
        return name

    def node(op, inputs, output, **attrs):
        nodes.append(helper.make_node(op, inputs, [output], name=output, **attrs))
        return output

    # Padding mask [B, 1, L], float.
    pad = const("padding_token", np.array(PADDING, np.int64))
    m = node("Equal", ["tokens", pad], "is_padding")
    m = node("Not", [m], "not_padding")
    m = node("Cast", [m], "mask_flat", to=TensorProto.FLOAT)
    mask = node("Unsqueeze", [m, const("axis_1", np.array([1], np.int64))], "mask")

    table = weight("embedding", weights["embedding"], 0)
    x = node("Gather", [table, "tokens"], "embedded")  # [B, L, E]
    x = node("Transpose", [x], "embedded_t", perm=[0, 2, 1])  # [B, E, L]
    x = node("Conv", [x, weight("project.w", weights["project.w"], 0), const("project.b", weights["project.b"])],
             "projected", kernel_shape=[1])
    for i, d in enumerate(DILATIONS):
        p = f"blocks.{i}"
        h = node("Conv", [x, weight(f"{p}.dw.w", weights[f"{p}.dw.w"], 0), const(f"{p}.dw.b", weights[f"{p}.dw.b"])],
                 f"{p}.dw", kernel_shape=[KERNEL], dilations=[d], group=channels,
                 pads=[d * (KERNEL // 2), d * (KERNEL // 2)])
        h = node("Relu", [h], f"{p}.dw_relu")
        h = node("Conv", [h, weight(f"{p}.pw.w", weights[f"{p}.pw.w"], 0), const(f"{p}.pw.b", weights[f"{p}.pw.b"])],
                 f"{p}.pw", kernel_shape=[1])
        h = node("Add", [x, h], f"{p}.residual")
        x = node("Relu", [h], f"{p}.out")
    # Max over positions that are not padding; mean over the same positions.
    penalty = node("Sub", [mask, const("one", np.array(1.0, np.float32))], "mask_minus_one")
    penalty = node("Mul", [penalty, const("mask_penalty", np.array(MASK_PENALTY, np.float32))], "penalty")
    top = node("ReduceMax", [node("Add", [x, penalty], "masked")], "top", axes=[2], keepdims=0)
    total = node("ReduceSum", [node("Mul", [x, mask], "kept"), const("axis_2", np.array([2], np.int64))], "total",
                 keepdims=0)
    count = node("ReduceSum", [mask, "axis_2"], "count", keepdims=0)
    mean = node("Div", [total, count], "mean")
    h = node("Concat", [top, mean], "pooled", axis=1)
    h = node("MatMul", [h, weight("hidden.w", weights["hidden.w"], 1)], "hidden_mm")
    h = node("Relu", [node("Add", [h, const("hidden.b", weights["hidden.b"])], "hidden_add")], "hidden")
    h = node("MatMul", [h, weight("out.w", weights["out.w"], 1)], "out_mm")
    h = node("Add", [h, const("out.b", weights["out.b"])], "logits")
    node("Softmax", [h], "probabilities", axis=1)

    graph = helper.make_graph(
        nodes, "shrike-tier1",
        [helper.make_tensor_value_info("tokens", TensorProto.INT64, ["batch", SEQUENCE])],
        [helper.make_tensor_value_info("probabilities", TensorProto.FLOAT, ["batch", len(CLASSES)])],
        inits)
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", OPSET)], producer_name="shrike-training")
    model.ir_version = IR_VERSION
    onnx.checker.check_model(model, full_check=True)
    return model


def count_parameters(weights):
    return int(sum(v.size for v in weights.values()))


def check_quantised(model):
    """Errors if a Conv, MatMul or Gemm weight, or the embedding, is not int8 through DequantizeLinear (C6)."""
    inits = {i.name: i for i in model.graph.initializer}
    produced = {o: n for n in model.graph.node for o in n.output}
    errors = []
    for n in model.graph.node:
        weights = {"Conv": [1], "MatMul": [1], "Gemm": [1], "Gather": [0]}.get(n.op_type, [])
        for i in weights:
            src = produced.get(n.input[i])
            if src is None or src.op_type != "DequantizeLinear":
                errors.append(f"{n.name}: input {n.input[i]} is not dequantised from int8")
                continue
            q = inits.get(src.input[0])
            if q is None or q.data_type != 3:  # TensorProto.INT8
                errors.append(f"{n.name}: {src.input[0]} is not an int8 initializer")
    return errors
