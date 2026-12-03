"""Policy as code and risk-acceptance exceptions (``--policy``, ``--exceptions``).

* :mod:`~startup_sbom.policy.findings`: findings and the policy field vocabulary
* :mod:`~startup_sbom.policy.documents`: the policy and exceptions YAML files
* :mod:`~startup_sbom.policy.engine`: evaluation into ``Report.policy``
* :mod:`~startup_sbom.policy.gate`: the one CI gate (``--fail-on`` plus the policy)
* :mod:`~startup_sbom.policy.view`: lookups over ``Report.policy`` for renderers

Submodules are imported directly; this package imports nothing so the report
renderers can use :mod:`~startup_sbom.policy.view` without import cycles.
"""
