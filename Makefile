# `make model` runs every stage of the training pipeline (spec 10.1, 10.2):
# ingest, extract, split, augment, train, export, calibrate, evaluate and
# bundle, from the data in RAW into WORK. training/README.md explains each
# stage, and "Training on the DGX Spark" the real run.
#
#   make model RAW=~/data/raw WORK=~/data/work [PYTHON=~/venv-w11/bin/python] [PREFILTER_VERSION=1]
#   make verify-vectors WORK=...   (on the other architecture, before bundle; C6)
#   make model-stages WORK=...     (train to bundle, on a finished `run`)
#
# RAW and WORK have no default and must be outside the repository: captured
# data never sits one `git add` away from a commit (AGENTS.md principle 5).
#
# PYTHON must have training/requirements.lock (or requirements-gpu.lock on
# the Spark) installed. The tools are built first: the shrike_core Python
# module (bindings/python), the ml-replay binary (crates/ml-replay) and
# ONNX Runtime 1.31.0 (scripts/fetch-onnxruntime).

PYTHON ?= python3
NAME ?= general
VERSION ?= 0.1.0
# Extra arguments for train, such as --epochs 5.
TRAIN_ARGS ?=
# Prefilter version of the run (contract C6); empty: shrike_core's newest.
# Every stage after extract inherits it from extract's report.
PREFILTER_VERSION ?=

PYMOD := $(CURDIR)/target/shrike-core-py
STAGE = cd training && PYTHONPATH=$(PYMOD) SHRIKE_ML_REPLAY=$(CURDIR)/target/release/ml-replay \
	$(PYTHON) -m shrike_training

.PHONY: model model-stages tools verify-vectors need-raw need-work

need-raw:
	@case "$(abspath $(RAW))/" in /|"$(CURDIR)"/*) echo "make: set RAW to a directory outside the repository" >&2; exit 2;; esac
need-work:
	@case "$(abspath $(WORK))/" in /|"$(CURDIR)"/*) echo "make: set WORK to a directory outside the repository" >&2; exit 2;; esac

model: need-raw need-work tools
	$(STAGE) run --raw $(abspath $(RAW)) --work $(abspath $(WORK)) \
		$(if $(PREFILTER_VERSION),--prefilter-version $(PREFILTER_VERSION))
	$(MAKE) model-stages

model-stages: need-work tools
	$(STAGE) train --work $(abspath $(WORK)) $(TRAIN_ARGS)
	$(STAGE) export --work $(abspath $(WORK))
	$(STAGE) calibrate --work $(abspath $(WORK))
	$(STAGE) evaluate --work $(abspath $(WORK))
	$(STAGE) bundle --work $(abspath $(WORK)) --name $(NAME) --version $(VERSION)

verify-vectors: need-work tools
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
