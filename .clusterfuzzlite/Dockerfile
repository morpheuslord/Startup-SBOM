# ClusterFuzzLite build image for the Atheris harnesses in fuzz/.
# The base image ships Python 3.11, atheris, PyInstaller and compile_python_fuzzer.
# Pinned by digest: bump it together with a local build_fuzzers + check_build run.
# A build-only image: ClusterFuzzLite runs build.sh in it as root (compile_python_fuzzer
# writes to $OUT and the base image's toolchain paths), so it has no non-root USER, and it
# is never run as a service, so it has no health check either.
# checkov:skip=CKV_DOCKER_3: build-only image; the OSS-Fuzz builder must run build.sh as root
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:ddef36ee22c7f36b3e0782a4c336cd863d9f13a276c0c2dc57e42dc06e2e842b
# uv (same version as CI) turns uv.lock into hash-pinned requirements for build.sh.
COPY --from=ghcr.io/astral-sh/uv:0.13.0@sha256:cdc6093146eb3ff6a40107b38f008b789e050e77ad87865e381d9917da55a168 /uv /usr/local/bin/uv
COPY . $SRC/startup-sbom
WORKDIR $SRC/startup-sbom
COPY .clusterfuzzlite/build.sh $SRC/
HEALTHCHECK NONE
