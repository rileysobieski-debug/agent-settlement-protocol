"""An SLA with payment in mock-usd and penalty_stake in mock-eur must
surface an AssetMismatchError at the arithmetic boundary.

The mismatch materializes when the sim arithmetic tries to combine the
two — we use `Money` arithmetic + a same-asset adapter lookup as the
boundary to exercise.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

import _bootstrap  # noqa: F401

from core.primitives.exceptions import AssetMismatchError
from core.primitives.money import Money
from core.primitives.sla import InterOrgSLA


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _future_iso(minutes: int = 60) -> str:
    return (
        datetime.now(timezone.utc) + timedelta(minutes=minutes)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_mixed_asset_sla_construction_itself_is_allowed(mock_usd, mock_eur):
    """InterOrgSLA.create allows payment/penalty in different assets —
    it is pure metadata until the arithmetic boundary. The mismatch has
    to appear where real math happens."""
    sla = InterOrgSLA.create(
        sla_id="sla-mix-1",
        requester_node_did="did:test:req",
        provider_node_did="did:test:prov",
        task_scope="mismatch test",
        deliverable_schema={},
        accuracy_requirement=0.9,
        latency_ms=100,
        payment=Money(Decimal("0.100000"), mock_usd),
        penalty_stake=Money(Decimal("0.05"), mock_eur),
        nonce=InterOrgSLA.new_nonce(),
        issued_at=_now_iso(),
        expires_at=_future_iso(),
    )
    assert sla.payment.asset.asset_id == "mock-usd"
    assert sla.penalty_stake.asset.asset_id == "mock-eur"


def test_mixed_asset_arithmetic_raises(mock_usd, mock_eur):
    """Adding payment + penalty_stake of different assets is the real
    boundary. `Money.__add__` surfaces `AssetMismatchError`."""
    pay = Money(Decimal("0.100000"), mock_usd)
    stake = Money(Decimal("0.05"), mock_eur)
    with pytest.raises(AssetMismatchError):
        _ = pay + stake


def test_cross_asset_balance_check_raises(
    adapter_registry_both, mock_usd, mock_eur
):
    """An attempt to check sufficient balance against the WRONG asset on
    a Money op surfaces via the `Money` comparison path. The adapter
    itself only operates per-asset, so the test asserts the arithmetic
    guard at the Money level — which is what the ledger relies on
    transitively."""
    stake = Money(Decimal("0.05"), mock_eur)
    fee = Money(Decimal("0.000100"), mock_usd)
    with pytest.raises(AssetMismatchError):
        _ = stake - fee
