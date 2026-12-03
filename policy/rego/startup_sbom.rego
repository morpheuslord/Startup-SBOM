# Rego versions of the sample rules in policy/startup-sbom.policy.yaml.
#
# Input: the native report (`startup-sbom scan TARGET -f json`, report.json).
#   conftest test --policy policy/rego report.json
#   opa eval -d policy/rego -i report.json 'data.main.deny'
#
# Findings covered by a risk exception (report.json `policy.accepted`, written when the
# scan ran with --exceptions) are skipped, as the built-in gate does.
package main

import rego.v1

active_statuses := {"affected", "no_fix_available", "under_investigation"}

root_goals := {"root", "container_escape"}

# Finding ids accepted by an exception (empty when the scan had no --exceptions).
accepted contains a.finding if some a in input.policy.accepted

# The threat-id scheme: threat-<first 12 hex of sha256("<vuln id>|<package id>")>.
finding_id(v) := sprintf("threat-%s", [substring(crypto.sha256(sprintf("%s|%s", [v.id, v.package])), 0, 12)])

active_vulns contains v if {
	some v in input.vulnerabilities
	v.status in active_statuses
	not finding_id(v) in accepted
}

# Threats of a vulnerability match (same vulnerability id and package id).
threats_of(v) := [t | some t in input.threats; t.vulnerability == v.id; t.package == v.package]

reachable(v) if {
	some t in threats_of(v)
	t.reachability != "installed"
}

network_exposed(v) if {
	some t in threats_of(v)
	t.network_exposed
}

# Goals of the chains a vulnerability match is a step of.
chain_goals(v) := {c.goal |
	some t in threats_of(v)
	some c in input.attack_chains
	some s in c.steps
	s.threat == t.id
}

# Vulnerability matches behind a chain's steps.
chain_vulns(c) := [v |
	some s in c.steps
	some t in input.threats
	t.id == s.threat
	some v in input.vulnerabilities
	v.id == t.vulnerability
	v.package == t.package
]

# ---------------------------------------------------------------- no-kev-reachable-root
deny contains msg if {
	some v in active_vulns
	v.kev != null
	reachable(v)
	some goal in chain_goals(v)
	goal in root_goals
	msg := sprintf("no-kev-reachable-root: %s in %s is KEV-listed and part of a chain to %s", [v.id, v.package_name, goal])
}

deny contains msg if {
	some c in input.attack_chains
	c.goal in root_goals
	not c.id in accepted
	some v in chain_vulns(c)
	v.kev != null
	msg := sprintf("no-kev-reachable-root: chain %s (%s -> %s) uses KEV-listed %s", [c.id, c.entry, c.goal, v.id])
}

# ---------------------------------------------------------------- epss-high-exposed
deny contains msg if {
	some v in active_vulns
	v.epss >= 0.5
	network_exposed(v)
	msg := sprintf("epss-high-exposed: %s in %s (EPSS %.2f) is network-exposed", [v.id, v.package_name, v.epss])
}

deny contains msg if {
	some c in input.attack_chains
	c.entry == "remote"
	not c.id in accepted
	some v in chain_vulns(c)
	v.epss >= 0.5
	msg := sprintf("epss-high-exposed: chain %s starts remotely and uses %s (EPSS %.2f)", [c.id, v.id, v.epss])
}

# ---------------------------------------------------------------- eol-distro
warn contains msg if {
	some f in input.supply_chain.findings
	f.kind == "eol_distro"
	not f.id in accepted
	msg := sprintf("eol-distro: %s", [f.title])
}
