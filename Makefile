# SPDX-License-Identifier: Apache-2.0
# Static zero-eval Makefile for Kernel Hardening Atlas.
# Supports standard PREFIX and DESTDIR staging plus 5-layer formal verification.

SHELL := /bin/sh
.DEFAULT_GOAL := help

PREFIX ?= $(HOME)/.local
DESTDIR ?=
BINDIR := $(PREFIX)/bin
SHAREDIR := $(PREFIX)/share/kha-atlas

PYTHON ?= python3
LAKE ?= lake
OCAMLC ?= ocamlc
OCAMLOPT ?= ocamlopt
Z3 ?= z3
NODE ?= node
JAVA_BIN ?= $(if $(JAVA_HOME),$(JAVA_HOME)/bin/java,$(if $(wildcard /opt/homebrew/opt/openjdk@21/bin/java),/opt/homebrew/opt/openjdk@21/bin/java,$(if $(wildcard /opt/homebrew/opt/openjdk/bin/java),/opt/homebrew/opt/openjdk/bin/java,java)))
TLA2TOOLS_JAR ?=

.PHONY: help check-no-shadow build-corpus export-formal lint test \
	verify-python verify-lean verify-hol verify-z3 verify-tla verify-web verify-all \
	install uninstall

help:
	@echo "Kernel Hardening Atlas build & verification targets:"
	@echo "  make build-corpus   Merge data/shards/*.json -> data/corpus.json"
	@echo "  make export-formal  Export data/corpus.json -> Lean 4 & OCaml HOL modules"
	@echo "  make verify-python  Schema, journalistic audit, CLI XDG, and install tests"
	@echo "  make verify-lean    Lean 4 anti-cheat audit + live lake build"
	@echo "  make verify-hol     OCaml LCF HOL kernel anti-cheat + proof execution"
	@echo "  make verify-z3      Z3 SMT-LIB2 proofs + Python Z3 corpus/matrix checks"
	@echo "  make verify-tla     TLA+ TLC model checking on all concurrent specs"
	@echo "  make verify-web     Build & verify static museum web exhibition"
	@echo "  make verify-all     Run all 5 formal/journalistic layers + web gate"
	@echo "  make test           Run Python unit, XDG CLI, hook, and install tests"
	@echo "  make lint           Run static syntax, schema, Dependabot, and TCB checks"
	@echo "  make install        Install kha-atlas and assets to DESTDIR/PREFIX"
	@echo "  make uninstall      Remove installed kha-atlas files from DESTDIR/PREFIX"

check-no-shadow:
	@$(PYTHON) -B -c "import os, sys; names = os.listdir('.'); bad = [n for n in names if n.lower() == 'gnumakefile' or (n.lower() == 'makefile' and n != 'Makefile')]; sys.exit('Shadow makefile detected: ' + ', '.join(bad)) if bad else None"

build-corpus: check-no-shadow
	$(PYTHON) -B pipeline/build_corpus.py --shards-dir data/shards --output data/corpus.json --schema schemas/knowledge_graph.schema.json

export-formal: check-no-shadow
	$(PYTHON) -B pipeline/export_formal.py --corpus data/corpus.json --lean-out formal/lean/KernelHardening/GeneratedData.lean --hol-out formal/hol/generated_corpus.ml

lint: check-no-shadow
	@for f in pipeline/*.py tests/*.py bin/kha-atlas .agents/hooks/tcb_guard.py; do \
		$(PYTHON) -B -c "import pathlib, sys; compile(pathlib.Path(sys.argv[1]).read_text('utf-8'), sys.argv[1], 'exec')" "$$f" || exit 1; \
	done
	@if command -v check-jsonschema >/dev/null 2>&1; then \
		check-jsonschema --check-metaschema schemas/knowledge_graph.schema.json || exit 1; \
		check-jsonschema --builtin-schema vendor.dependabot .github/dependabot.yml || exit 1; \
	fi
	@$(PYTHON) -B -c "import json, pathlib, sys; cfg = json.loads(pathlib.Path('.agents/project.json').read_text()); assert cfg['language'] == 'python' and cfg['formal_system'] == 'lean4' and isinstance(cfg['allowed_subsystems'], list)"

test: check-no-shadow
	$(PYTHON) -B -m unittest discover -s tests -v

verify-python: lint test
	@if [ -f data/corpus.json ]; then \
		$(PYTHON) -B pipeline/audit_corpus.py --corpus data/corpus.json --schema schemas/knowledge_graph.schema.json || exit 1; \
		if ls data/shards/*.json >/dev/null 2>&1; then \
			$(PYTHON) -B pipeline/build_corpus.py --shards-dir data/shards --output data/corpus.json --schema schemas/knowledge_graph.schema.json --check || exit 1; \
		fi; \
		if [ -f formal/lean/KernelHardening/GeneratedData.lean ] && [ -f formal/hol/generated_corpus.ml ]; then \
			$(PYTHON) -B pipeline/export_formal.py --corpus data/corpus.json --lean-out formal/lean/KernelHardening/GeneratedData.lean --hol-out formal/hol/generated_corpus.ml --check || exit 1; \
		fi; \
	fi

verify-lean: check-no-shadow
	$(PYTHON) -B pipeline/audit_formal.py --target lean --lean-dir formal/lean
	cd formal/lean && $(LAKE) build

verify-hol: check-no-shadow
	$(PYTHON) -B pipeline/audit_formal.py --target hol --hol-dir formal/hol
	sh formal/hol/run_hol.sh

verify-z3: check-no-shadow
	$(PYTHON) -B formal/z3/verify_smt2.py
	$(PYTHON) -B formal/z3/verify_corpus_z3.py
	$(PYTHON) -B formal/z3/solve_exploit_matrix.py --check

verify-tla: check-no-shadow
	TLA2TOOLS_JAR="$(TLA2TOOLS_JAR)" JAVA_BIN="$(JAVA_BIN)" sh formal/tla/run_tla.sh

verify-web: check-no-shadow
	$(NODE) web/build.mjs

verify-all: verify-python verify-lean verify-hol verify-z3 verify-tla verify-web

install: check-no-shadow
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 bin/kha-atlas "$(DESTDIR)$(BINDIR)/kha-atlas"
	install -d "$(DESTDIR)$(SHAREDIR)/schemas"
	install -m 0644 schemas/knowledge_graph.schema.json "$(DESTDIR)$(SHAREDIR)/schemas/knowledge_graph.schema.json"
	install -d "$(DESTDIR)$(SHAREDIR)/pipeline"
	for f in pipeline/__init__.py pipeline/schema_check.py pipeline/audit_corpus.py pipeline/build_corpus.py pipeline/export_formal.py pipeline/audit_formal.py; do \
		install -m 0644 "$$f" "$(DESTDIR)$(SHAREDIR)/$$f" || exit 1; \
	done
	if [ -f data/corpus.json ] || [ -f data/z3_exploit_matrix.json ]; then \
		install -d "$(DESTDIR)$(SHAREDIR)/data"; \
	fi
	if [ -f data/corpus.json ]; then \
		install -m 0644 data/corpus.json "$(DESTDIR)$(SHAREDIR)/data/corpus.json"; \
	fi
	if [ -f data/z3_exploit_matrix.json ]; then \
		install -m 0644 data/z3_exploit_matrix.json "$(DESTDIR)$(SHAREDIR)/data/z3_exploit_matrix.json"; \
	fi
	if [ -d web/dist ]; then \
		install -d "$(DESTDIR)$(SHAREDIR)/web/dist"; \
		(cd web/dist && find . -mindepth 1 -type d | sort) | while IFS= read -r rel_dir; do \
			install -d "$(DESTDIR)$(SHAREDIR)/web/dist/$$rel_dir" || exit 1; \
		done; \
		(cd web/dist && find . -type f | sort) | while IFS= read -r rel_file; do \
			install -m 0644 "web/dist/$$rel_file" "$(DESTDIR)$(SHAREDIR)/web/dist/$$rel_file" || exit 1; \
		done; \
	fi

uninstall: check-no-shadow
	rm -f "$(DESTDIR)$(BINDIR)/kha-atlas"
	rm -f "$(DESTDIR)$(SHAREDIR)/schemas/knowledge_graph.schema.json"
	for f in __init__.py schema_check.py audit_corpus.py build_corpus.py export_formal.py audit_formal.py; do \
		rm -f "$(DESTDIR)$(SHAREDIR)/pipeline/$$f"; \
	done
	rm -f "$(DESTDIR)$(SHAREDIR)/data/corpus.json"
	rm -f "$(DESTDIR)$(SHAREDIR)/data/z3_exploit_matrix.json"
	if [ -d web/dist ] && [ -d "$(DESTDIR)$(SHAREDIR)/web/dist" ]; then \
		(cd web/dist && find . -type f | sort) | while IFS= read -r rel_file; do \
			rm -f "$(DESTDIR)$(SHAREDIR)/web/dist/$$rel_file"; \
		done; \
		(cd web/dist && find . -mindepth 1 -type d | sort -r) | while IFS= read -r rel_dir; do \
			rmdir "$(DESTDIR)$(SHAREDIR)/web/dist/$$rel_dir" 2>/dev/null || true; \
		done; \
		rmdir "$(DESTDIR)$(SHAREDIR)/web/dist" 2>/dev/null || true; \
		rmdir "$(DESTDIR)$(SHAREDIR)/web" 2>/dev/null || true; \
	fi
	rmdir "$(DESTDIR)$(SHAREDIR)/schemas" 2>/dev/null || true
	rmdir "$(DESTDIR)$(SHAREDIR)/pipeline" 2>/dev/null || true
	rmdir "$(DESTDIR)$(SHAREDIR)/data" 2>/dev/null || true
	rmdir "$(DESTDIR)$(SHAREDIR)" 2>/dev/null || true
