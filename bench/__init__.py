"""Public, reproducible benchmark of Startup-SBOM against Trivy and Grype.

Not part of the ``startup_sbom`` package: this harness runs containers (including the
target images, to read their package databases), which Startup-SBOM itself never does.
See ``Docs/design/benchmark.md``.
"""
