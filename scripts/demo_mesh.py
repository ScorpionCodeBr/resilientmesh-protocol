"""Checkout shim: the demo lives in the installed package (`rmp.demo`)
so `rmp demo` also works from a wheel install, where `scripts/` is
not present. This file keeps `python scripts/demo_mesh.py` and
`from scripts.demo_mesh import run_demo` working in a checkout.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rmp.demo import run_demo  # noqa: E402,F401

if __name__ == "__main__":
    summary = run_demo(real_time=True)
    sys.exit(0 if summary["ok"] else 1)
