"""End-to-end sim tests (updated for v1a oracle semantics).

Covers:
  - Happy path: sim completes with oracle verdict_issued + release_from_verdict
    events in the settlement ledger.
  - Asset-swap drill: rerunning with a different `asset_id` flows
    through the sim identically, with precision honoring the new asset.

v1a changes vs v0 tests:
  - Random seeds no longer control outcome; the sim is deterministic given
    (schema, artifact). Happy path always produces COMPLETE with the default
    deliverable_schema.
  - Event sequence is now: lock, verdict_issued, release_from_verdict (happy)
    or lock, verdict_issued, slash_from_verdict (rejected/failed).
  - ctx.success removed; ctx.verdict.result is the outcome signal.
  - ctx.release_receipt is set on COMPLETE; ctx.slash_receipt on FAILED.
"""
from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest

import _bootstrap  # noqa: F401

from core.primitives.money import Money
from core.primitives.settlement_ledger import SettlementEventLedger

from researcher_loop import (
    ACTIVE_ASSET_ID,
    PROVIDER_DID,
    REQUESTER_DID,
    SettlementState,
    run_sim,
)


def test_sim_happy_path_completes(tmp_path):
    """Default schema + matching artifact -> COMPLETE outcome every time."""
    ctx = run_sim(
        "integration-happy-path",
        ledger_dir=tmp_path / "run-happy",
    )
    assert ctx.state == SettlementState.COMPLETE
    assert ctx.release_receipt is not None
    assert ctx.release_receipt.outcome == "released"
    assert ctx.verdict is not None
    assert ctx.verdict.result == "accepted"

    # Event ledger on disk has the full oracle + settlement trail.
    events_dir = ctx.ledger.events.ledger_dir
    jsonl = events_dir / "events.jsonl"
    assert jsonl.exists()
    lines = [line for line in jsonl.read_text().splitlines() if line.strip()]
    kinds = [json.loads(line)["kind"] for line in lines]
    assert kinds == ["lock", "verdict_issued", "release_from_verdict"]

    # Per-event markdown companions exist.
    md_files = list(events_dir.glob("*.md"))
    assert len(md_files) == 3

    # Reloading via SettlementEventLedger reconstructs the same sequence.
    replay = SettlementEventLedger(events_dir)
    replay_events = replay.load_all()
    assert [e.kind for e in replay_events] == [
        "lock", "verdict_issued", "release_from_verdict"
    ]
    # DIDs flowed through to the audit entries.
    for ev in replay_events:
        assert ev.principals["requester_did"] == REQUESTER_DID
        assert ev.principals["provider_did"] == PROVIDER_DID


def test_sim_asset_swap_drill_mock_eur(tmp_path):
    """THE asset-swap drill: rerun the sim with `asset_id="mock-eur"` and
    confirm precision + flow are consistent. No other code changes."""
    ctx = run_sim(
        "asset-swap-drill",
        asset_id="mock-eur",
        ledger_dir=tmp_path / "eur-run",
    )
    assert ctx.state == SettlementState.COMPLETE

    # The SLA amounts used the 2-decimal precision the mock-eur asset
    # ships with.
    sla = ctx.sla
    assert sla.payment.asset.asset_id == "mock-eur"
    assert sla.penalty_stake.asset.asset_id == "mock-eur"
    # 2 decimals exactly.
    assert sla.payment.to_dict()["quantity"] == "0.10"
    assert sla.penalty_stake.to_dict()["quantity"] == "0.05"

    # Event ledger tags every event with the swapped asset.
    events = ctx.ledger.all_events()
    assert all(e.asset_id == "mock-eur" for e in events)


def test_default_asset_id_constant():
    """The default asset-swap target is the documented constant."""
    assert ACTIVE_ASSET_ID == "mock-usd"
