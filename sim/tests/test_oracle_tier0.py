"""End-to-end Tier 0 oracle tests.

Covers:
  - Happy path: matching schema + artifact -> COMPLETE, verdict_issued +
    release_from_verdict in ledger.
  - Rejected path: artifact fails schema validation -> FAILED, verdict_issued
    + slash_from_verdict in ledger.
  - Refunded path: malformed SLA schema -> verdict_issued + refund_from_verdict
    in ledger.

Each case asserts:
  - verdict.verify_signature() passes.
  - verdict.evaluator_did equals the requester DID.
"""
from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from pathlib import Path

import pytest

import _bootstrap  # noqa: F401

from core.primitives.oracle import Oracle, OracleVerdict
from core.primitives.schema_verifier import SchemaVerifier

from researcher_loop import (
    PROVIDER_DID,
    REQUESTER_DID,
    SettlementState,
    _build_fixtures,
    run_sim,
)
from ontology import build_inter_org_sla


# ─── Helpers ──────────────────────────────────────────────────────────────────

_VALID_SCHEMA = {
    "kind": "json_schema",
    "spec_version": "2020-12",
    "schema": {
        "type": "object",
        "required": ["result", "quality_score"],
        "properties": {
            "result": {"type": "string"},
            "quality_score": {"type": "number", "minimum": 0, "maximum": 1},
        },
    },
}

_MALFORMED_SCHEMA = {
    "kind": "json_schema",
    "spec_version": "2020-12",
    # Missing the required "schema" key -- causes refunded result.
}


def _make_valid_artifact() -> bytes:
    return json.dumps({"result": "ok", "quality_score": 0.95}).encode("utf-8")


def _make_failing_artifact() -> bytes:
    """Artifact missing required 'result' field -- will fail schema validation."""
    return json.dumps({"quality_score": 0.95}).encode("utf-8")


# ─── Tests ────────────────────────────────────────────────────────────────────

def test_tier0_happy_path(tmp_path):
    """Default schema + valid artifact -> COMPLETE, accepted verdict."""
    ctx = run_sim(
        "tier0-happy-test",
        ledger_dir=tmp_path / "happy",
    )
    assert ctx.state == SettlementState.COMPLETE
    assert ctx.verdict is not None
    assert ctx.verdict.result == "accepted"
    assert ctx.verdict.tier == 0

    # Signature is valid.
    ctx.verdict.verify_signature()

    # Evaluator DID is the requester (oracle is owned by requester node).
    assert ctx.verdict.evaluator_did == REQUESTER_DID

    # Event trail: lock, verdict_issued, release_from_verdict.
    events = ctx.ledger.all_events()
    kinds = [e.kind for e in events]
    assert kinds == ["lock", "verdict_issued", "release_from_verdict"]

    # release_from_verdict receipt is "released".
    assert ctx.release_receipt is not None
    assert ctx.release_receipt.outcome == "released"


def test_tier0_rejected_path(tmp_path):
    """Artifact that fails schema validation -> FAILED, rejected verdict,
    slash_from_verdict in ledger."""
    # Build fixtures manually so we can inject a failing artifact into
    # the context before the oracle sees it.
    ledger, req_kp, prov_kp, oracle = _build_fixtures(
        asset_id="mock-usd",
        ledger_dir=tmp_path / "rejected",
    )
    from core.primitives.money import Money
    from core.primitives.asset import AssetRegistry
    from pathlib import Path as _Path

    asset_registry = ledger.adapters.asset_registry
    asset = asset_registry.get("mock-usd")

    ledger.fund_account(REQUESTER_DID, Money(Decimal("1.000000"), asset))
    ledger.fund_account(PROVIDER_DID, Money(Decimal("0.500000"), asset))

    # Build SLA with valid schema.
    sla = build_inter_org_sla(
        requester_did=REQUESTER_DID,
        provider_did=PROVIDER_DID,
        task_scope="rejected-path test",
        asset=asset,
        payment_qty=Decimal("0.001000"),
        penalty_qty=Decimal("0.000500"),
        deliverable_schema=_VALID_SCHEMA,
    )
    # Bind delivery hash before signing so signatures commit to the hash.
    bad_artifact = _make_failing_artifact()
    artifact_hash = hashlib.sha256(bad_artifact).hexdigest()
    sla = sla.with_delivery_hash(artifact_hash)
    sla = sla.sign_as_requester(req_kp).sign_as_provider(prov_kp)

    # Lock escrow.
    handle = ledger.lock_escrow(sla, principal=PROVIDER_DID)

    # Evaluate via oracle.
    verdict = oracle.evaluate_tier0(sla, bad_artifact)
    assert verdict.result == "rejected"
    assert verdict.tier == 0
    verdict.verify_signature()
    assert verdict.evaluator_did == REQUESTER_DID

    # Settle.
    receipt = ledger.release_pending_verdict(sla=sla, handle=handle, verdict=verdict)
    assert receipt.outcome == "slashed"

    # Event trail includes slash_from_verdict.
    events = ledger.all_events()
    kinds = [e.kind for e in events]
    assert kinds == ["lock", "verdict_issued", "slash_from_verdict"]


def test_tier0_refunded_path(tmp_path):
    """Malformed SLA schema -> refunded verdict, refund_from_verdict in ledger."""
    ledger, req_kp, prov_kp, oracle = _build_fixtures(
        asset_id="mock-usd",
        ledger_dir=tmp_path / "refunded",
    )
    from core.primitives.money import Money

    asset = ledger.adapters.asset_registry.get("mock-usd")

    ledger.fund_account(REQUESTER_DID, Money(Decimal("1.000000"), asset))
    ledger.fund_account(PROVIDER_DID, Money(Decimal("0.500000"), asset))

    # Build SLA with a malformed schema envelope (missing "schema" key).
    sla = build_inter_org_sla(
        requester_did=REQUESTER_DID,
        provider_did=PROVIDER_DID,
        task_scope="refunded-path test",
        asset=asset,
        payment_qty=Decimal("0.001000"),
        penalty_qty=Decimal("0.000500"),
        deliverable_schema=_MALFORMED_SCHEMA,
    )
    # Bind delivery hash before signing.
    artifact = _make_valid_artifact()
    artifact_hash = hashlib.sha256(artifact).hexdigest()
    sla = sla.with_delivery_hash(artifact_hash)
    sla = sla.sign_as_requester(req_kp).sign_as_provider(prov_kp)

    # Lock escrow.
    handle = ledger.lock_escrow(sla, principal=PROVIDER_DID)

    # Evaluate via oracle -- expect refunded due to malformed schema.
    verdict = oracle.evaluate_tier0(sla, artifact)
    assert verdict.result == "refunded"
    assert verdict.tier == 0
    verdict.verify_signature()
    assert verdict.evaluator_did == REQUESTER_DID

    # Settle.
    receipt = ledger.release_pending_verdict(sla=sla, handle=handle, verdict=verdict)
    assert receipt.outcome == "released"

    # Event trail includes refund_from_verdict.
    events = ledger.all_events()
    kinds = [e.kind for e in events]
    assert kinds == ["lock", "verdict_issued", "refund_from_verdict"]
