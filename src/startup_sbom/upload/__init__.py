"""Send finished reports to the systems that track them (``startup-sbom upload``).

:mod:`startup_sbom.upload.dtrack` holds the Dependency-Track client; it is imported
lazily by the command so the CLI starts without loading the HTTP stack.
"""
