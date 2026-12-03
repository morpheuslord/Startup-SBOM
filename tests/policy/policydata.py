"""Constants and helpers shared by the policy tests (finding ids of the fixture report)."""

from __future__ import annotations

from datetime import date

from reportdata import LIBC32, LZMA, SSHD, SUDO

from startup_sbom.threat.reverse import threat_id_for

#: A fixed "today" so expiry tests never depend on the calendar.
TODAY = date(2026, 12, 3)
EOL_ID = "SC-EOL0000001"

#: Finding ids of the active vulnerability matches in ``reportdata.build_report``.
SSHD_6387 = threat_id_for("CVE-2024-6387", SSHD)  # high, KEV, network service, Act, chain AC-0002
LZMA_3094 = threat_id_for("CVE-2024-3094", LZMA)  # critical, EPSS .86, linked by service, Attend
LIBC_0001 = threat_id_for("CVE-2023-0001", LIBC32)  # medium, installed, Track
LIBC_0002 = threat_id_for("CVE-2023-0002", LIBC32)  # low, KEV, no threat, installed
SUDO_7777 = threat_id_for("CVE-2023-7777", SUDO)  # high, setuid, Track*, chain AC-0001
CHAIN_NGINX_SUDO = "AC-0001"  # remote -> root, score 78 (high), no KEV
CHAIN_SSHD = "AC-0002"  # remote -> root, score 90 (critical), KEV via CVE-2024-6387
SC_THIRD_PARTY = "SC-0001"  # third_party_repo, medium, subject liblzma5
SC_UNMANAGED = "SC-0002"  # unmanaged_binary, high
