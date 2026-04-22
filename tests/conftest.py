"""
tests/conftest.py -- sys.path bootstrap + shared fixtures for the test suite.

Minimal by design. The Company-OS-specific fixtures (vault_dir, company,
departments) are NOT ported here because this repo is the settlement and
oracle protocol only. If a downstream integrator wraps this layer in a
larger framework, they can add their own fixtures in a parent conftest.
"""
from __future__ import annotations

import sys
from pathlib import Path

# Ensure the repo root is importable so `from core.primitives import ...` works.
_PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(_PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(_PROJECT_DIR))

import pytest  # noqa: E402


@pytest.fixture
def asset_registry():
    """Fresh AssetRegistry loaded from the repo's asset_registry dir."""
    from core.primitives.asset import AssetRegistry

    reg = AssetRegistry()
    root = _PROJECT_DIR / "core" / "primitives" / "asset_registry"
    reg.load(root)
    return reg
