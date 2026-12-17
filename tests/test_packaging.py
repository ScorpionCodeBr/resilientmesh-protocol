"""The installed wheel must be self-contained.

Regression: `rmp demo` imported `scripts.demo_mesh`, but `scripts/`
is not part of the wheel (pyproject packages only `rmp*`), so the
demo crashed with ModuleNotFoundError for anyone who installed the
package instead of cloning the repo. The demo now lives in
`rmp.demo`; `scripts/demo_mesh.py` is only a checkout shim.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_cli_imports_demo_from_package_not_scripts():
    tree = ast.parse((ROOT / "rmp" / "cli.py").read_text())
    imported = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert "rmp.demo" in imported
    assert not any(m == "scripts" or m.startswith("scripts.") for m in imported)


def test_demo_module_ships_inside_package():
    assert (ROOT / "rmp" / "demo.py").is_file()
    from rmp.demo import run_demo

    assert callable(run_demo)


def test_sdist_manifest_ships_the_testable_source_tree():
    """Regression: the sdist shipped tests/test_*.py without
    tests/conftest.py, the shared vectors, docs/ or scripts/, so
    pytest from an unpacked sdist died at collection. MANIFEST.in
    must graft every tree the suite reads from."""
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    grafted = {
        line.split()[1]
        for line in manifest.splitlines()
        if line.startswith("graft ")
    }
    assert {"android", "docs", "impl-js", "impl-rs", "scripts",
            "tests"} <= grafted


def test_setuptools_floor_can_parse_the_license_field():
    """Regression: license = "MIT" is a PEP 639 SPDX expression,
    which setuptools accepts only from 77.0; the declared >=68
    floor let offline/distro builds on setuptools 68-76 die with
    a confusing pyproject validation error."""
    import re

    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    if re.search(r'^license = "[^"]+"$', text, re.MULTILINE):
        floor = re.search(r'"setuptools>=(\d+)"', text)
        assert floor and int(floor.group(1)) >= 77
