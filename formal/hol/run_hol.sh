#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Build and execute the OCaml LCF HOL Kernel verification suite.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"

if command -v ocamlopt >/dev/null 2>&1; then
  ocamlopt -o verify_corpus_bin \
    hol_kernel.mli hol_kernel.ml security_theorems.ml generated_corpus.ml verify_corpus.ml
else
  ocamlc -o verify_corpus_bin \
    hol_kernel.mli hol_kernel.ml security_theorems.ml generated_corpus.ml verify_corpus.ml
fi

./verify_corpus_bin
