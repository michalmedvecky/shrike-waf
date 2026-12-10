# `make model` runs every stage of the training pipeline (spec 10.1, 10.2):
# ingest, extract, split, augment, train, export, calibrate, evaluate and
# bundle, from the data in RAW into WORK. training/README.md explains each
# stage, and "Training on the DGX Spark" the real run.
#
#   make model RAW=~/data/raw WORK=~/data/work [PYTHON=~/venv-w11/bin/python]
#   make verify-vectors WORK=...   (on the other architecture, before bundle; C6)
#   make model-stages WORK=...     (train to bundle, on a finished `run`)
#
# PYTHON must have training/requirements.lock (or requirements-gpu.lock on
# the Spark) installed. The tools are built first: the shrike_core Python
# module (bindings/python), the ml-replay binary (crates/ml-replay) and
# ONNX Runtime 1.31.0 (scripts/fetch-onnxruntime).

RAW ?= data/raw
WORK ?= data/work
PYTHON ?= python3
NAME ?= general
VERSION ?= 0.1.0
# Extra arguments for the stages, such as --epochs 5 or --allow-single-arch.
TRAIN_ARGS ?=
BUNDLE_ARGS ?=

PYMOD := $(CURDIR)/target/shrike-core-py
STAGE = cd training && PYTHONPATH=$(PYMOD) SHRIKE_ML_REPLAY=$(CURDIR)/target/release/ml-replay \
	$(PYTHON) -m shrike_training

.PHONY: model model-stages tools verify-vectors

model: tools
	$(STAGE) run --raw $(abspath $(RAW)) --work $(abspath $(WORK))
	$(MAKE) model-stages

model-stages: tools
	$(STAGE) train --work $(abspath $(WORK)) $(TRAIN_ARGS)
	$(STAGE) export --work $(abspath $(WORK))
	$(STAGE) calibrate --work $(abspath $(WORK))
	$(STAGE) evaluate --work $(abspath $(WORK))
	$(STAGE) bundle --work $(abspath $(WORK)) --name $(NAME) --version $(VERSION) $(BUNDLE_ARGS)

verify-vectors: tools
	$(STAGE) verify-vectors --work $(abspath $(WORK))

tools:
	cargo build --manifest-path bindings/python/Cargo.toml --release --locked --features extension-module
	mkdir -p $(PYMOD)
	if [ -f bindings/python/target/release/libshrike_core_py.so ]; then \
		cp bindings/python/target/release/libshrike_core_py.so $(PYMOD)/shrike_core.abi3.so; \
	else \
		cp bindings/python/target/release/libshrike_core_py.dylib $(PYMOD)/shrike_core.abi3.so; \
	fi
	scripts/fetch-onnxruntime >/dev/null
	cargo build --release --locked -p ml-replay
