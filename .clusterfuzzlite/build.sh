#!/bin/bash -eu
# Build every fuzz/fuzz_*.py harness into $OUT, each with its seed corpus.
# Runtime dependencies exactly as locked in uv.lock, verified by hash; then the project
# itself from a locally built wheel, without letting pip resolve anything else.
work="$(mktemp -d)"
uv export --frozen --no-dev --no-emit-project --format requirements.txt \
  --output-file "$work/requirements.txt" > /dev/null
pip3 install --require-hashes -r "$work/requirements.txt"
uv build --wheel --out-dir "$work/dist" > /dev/null
pip3 install --no-deps "$work"/dist/*.whl
python3 fuzz/make_seeds.py "$OUT"
for fuzzer in fuzz/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer"
done
