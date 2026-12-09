# Makefile — repo-level entry points

# There is no root build: the C, Go and Python parts are built by the
# sub-Makefiles under linux/, windows/, macos/, bridge/, shim/, vault/, relay/
# and tests/, and by the workflows under .github/workflows/. This file is not a
# build file. It exists so that the *checks* have one name, so that "verify the
# repository" is a single command that does not change when a check is added,
# and so that ISO/IEC/IEEE 42020's architecture-evaluation activity has an
# owner that is not a person.

# ---------------------------------------------------------------------------
# The gates
# ---------------------------------------------------------------------------
# Every check below is already run by a workflow: `kernel-build.yml` runs the
# two architecture checks, `tests.yml` runs `make -C tests/unit check`,
# `behavioural-tests.yml` runs the BDD suite. This file repeats them so a
# contributor can run what CI runs, on the host, before pushing. The paths
# here match those workflows exactly; do not "simplify" one without the other.

.PHONY: help
help:
	@echo "POOL repository checks (run before pushing; CI runs the same set)"
	@echo ""
	@echo "  make check     every gate below"
	@echo "  make arch      architecture drift: include graph vs model.toml"
	@echo "  make model     model.toml vs the linter's copied tables"
	@echo "  make trace     traceability.md vs features vs RUNTIME_INTEGRITY.md"
	@echo "  make bdd       the godog BDD suite (needs Go; 261 scenarios)"
	@echo "  make unit      the C unit tests under tests/unit"
	@echo "  make exporter  the Prometheus exporter parser self-test"
	@echo "  make sbom      regenerate the CycloneDX SBOM"
	@echo ""
	@echo "  make clean     remove build artefacts"
	@echo ""
	@echo "The arch, model and trace gates need bash on PATH; those three are"
	@echo "bash, not POSIX sh, deliberately: they predate this file and run in"
	@echo "the minimal kernel-build CI image."

.PHONY: check
check: arch model trace unit exporter
	@echo ""
	@echo "all gates green"

# ---------------------------------------------------------------------------
# Architecture (ISO/IEC/IEEE 42010 architecture description, 42020 clause 10.4.4)
# ---------------------------------------------------------------------------

.PHONY: arch
arch:
	@bash scripts/check-architecture.sh

.PHONY: model
model:
	@bash scripts/check-model-consistency.sh

.PHONY: trace
trace:
	@bash scripts/check-traceability.sh

# ---------------------------------------------------------------------------
# Behaviour (tenet T2: verify what code does, not what it is)
# ---------------------------------------------------------------------------
# `bdd` is deliberately NOT part of `check`: it needs a Go toolchain and, for
# most of its 261 scenarios, a built `pool.ko`. Run it on its own.

.PHONY: bdd
bdd:
	cd tests && go test -count=1 ./...

.PHONY: unit
unit:
	$(MAKE) -C tests/unit check

.PHONY: exporter
exporter:
	$(PYTHON) tools/pool_exporter.py --self-test

# ---------------------------------------------------------------------------
# Release
# ---------------------------------------------------------------------------

.PHONY: sbom
sbom:
	$(PYTHON) scripts/generate-sbom.py

.PHONY: clean
clean:
	rm -rf scripts/__pycache__
	find . -name '*.o' -not -path './.git/*' -exec rm -f {} +
	@echo "cleaned build artefacts (root __* scratch files are gitignored)"

# ---------------------------------------------------------------------------
# Toolchain names.
#
# PYTHON: ubuntu-latest provides python3 but not python; the Windows runners
# provide python. Prefer whichever exists rather than picking one and
# documenting the other.
# ---------------------------------------------------------------------------

PYTHON := $(shell command -v python3 >/dev/null 2>&1 && echo python3 || echo python)

# ---------------------------------------------------------------------------
# A bare `make` shows the help rather than building nothing in silence.
# ---------------------------------------------------------------------------

.DEFAULT_GOAL := help
