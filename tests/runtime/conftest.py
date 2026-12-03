"""Make the fake /proc builder and the threat-test factory importable."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "threat"))
sys.path.insert(0, str(Path(__file__).parent.parent / "explain"))
