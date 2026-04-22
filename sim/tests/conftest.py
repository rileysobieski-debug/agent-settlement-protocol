"""conftest for the agent-settlement-sim test suite.

Adds the sim dir (and transitively the company-os package) to sys.path so
tests can `import _bootstrap, ledger, ontology, researcher_loop` directly.
Provides fixtures for AssetRegistry, AdapterRegistry, NodeRegistry,
SettlementEventLedger, and Ed25519 keypairs.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Ensure the sim package root is importable first; its _bootstrap.py then
# extends sys.path to include company-os.
_SIM_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SIM_DIR not in sys.path:
    sys.path.insert(0, _SIM_DIR)

import _bootstrap  # noqa: F401,E402 — extends sys.path to include company-os

import pytest  # noqa: E402

from core.primitives.asset import AssetRegistry  # noqa: E402
from core.primitives.identity import Ed25519Keypair  # noqa: E402
from core.primitives.node_registry import NodeRegistry  # noqa: E402
from core.primitives.settlement_adapters.base import AdapterRegistry  # noqa: E402
from core.primitives.settlement_adapters.mock_adapter import (  # noqa: E402
    MockSettlementAdapter,
)
from core.primitives.settlement_ledger import SettlementEventLedger  # noqa: E402

from ledger import Ledger  # noqa: E402


# ---------------------------------------------------------------------------
# Registry fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def asset_registry() -> AssetRegistry:
    reg = AssetRegistry()
    reg.load(Path(_bootstrap.asset_registry_root()))
    return reg


@pytest.fixture
def mock_usd(asset_registry):
    return asset_registry.get("mock-usd")


@pytest.fixture
def mock_eur(asset_registry):
    return asset_registry.get("mock-eur")


@pytest.fixture
def adapter_registry_usd(asset_registry, mock_usd):
    reg = AdapterRegistry(asset_registry)
    reg.register(MockSettlementAdapter(supported_assets=(mock_usd,)))
    return reg


@pytest.fixture
def adapter_registry_both(asset_registry, mock_usd, mock_eur):
    """Registry with a single adapter supporting both mock-usd AND
    mock-eur. Used by the asset-mismatch test to isolate the mismatch
    error to Money-level arithmetic rather than adapter lookup."""
    reg = AdapterRegistry(asset_registry)
    reg.register(MockSettlementAdapter(supported_assets=(mock_usd, mock_eur)))
    return reg


@pytest.fixture
def node_registry(tmp_path) -> NodeRegistry:
    root = tmp_path / "nodes"
    root.mkdir()
    reg = NodeRegistry()
    reg.load(root)
    return reg


@pytest.fixture
def event_ledger(tmp_path) -> SettlementEventLedger:
    return SettlementEventLedger(tmp_path / "events")


# ---------------------------------------------------------------------------
# Keypair fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def requester_keypair() -> Ed25519Keypair:
    return Ed25519Keypair.generate()


@pytest.fixture
def provider_keypair() -> Ed25519Keypair:
    return Ed25519Keypair.generate()


@pytest.fixture
def attacker_keypair() -> Ed25519Keypair:
    """A third keypair used by the Sybil-defense test — the attacker
    tries to sign claiming a registered DID they don't own."""
    return Ed25519Keypair.generate()


# ---------------------------------------------------------------------------
# DIDs + a pre-wired Ledger
# ---------------------------------------------------------------------------
REQUESTER_DID = "did:companyos:test-requester"
PROVIDER_DID = "did:companyos:test-provider"


@pytest.fixture
def dids():
    return REQUESTER_DID, PROVIDER_DID


@pytest.fixture
def registered_nodes(node_registry, requester_keypair, provider_keypair):
    node_registry.register(REQUESTER_DID, requester_keypair.public_key)
    node_registry.register(PROVIDER_DID, provider_keypair.public_key)
    return node_registry


@pytest.fixture
def ledger(adapter_registry_usd, event_ledger, registered_nodes):
    return Ledger(
        adapter_registry=adapter_registry_usd,
        event_ledger=event_ledger,
        node_registry=registered_nodes,
    )
