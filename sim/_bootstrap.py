"""
_bootstrap.py -- make `core.primitives.*` importable from the sim.

In the agent-settlement-protocol repo, the sim lives at <repo>/sim/ and
core.primitives lives at <repo>/core/primitives/. This module adds the
repo root to sys.path so `from core.primitives.* import ...` resolves.

Every sim module does `import _bootstrap` at the top, BEFORE any
`from core.primitives.* import ...`. Idempotent.
"""
from __future__ import annotations

import os
import sys

_SIM_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.normpath(os.path.join(_SIM_DIR, ".."))

if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)


def repo_root() -> str:
    """Absolute path to the repo root (where core/ and tests/ live)."""
    return _REPO_ROOT


def asset_registry_root() -> str:
    """Absolute path to the shipped asset-registry YAML directory."""
    return os.path.join(_REPO_ROOT, "core", "primitives", "asset_registry")
