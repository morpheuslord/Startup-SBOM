#!/bin/bash -eu
# Build every fuzz/fuzz_*.py harness into $OUT, each with its seed corpus.
pip3 install .
python3 fuzz/make_seeds.py "$OUT"
for fuzzer in fuzz/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer"
done
