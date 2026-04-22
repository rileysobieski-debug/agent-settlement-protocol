"""Tier 3 founder-override tests.

Scenario:
  1. Deliver an artifact that fails schema validation -> rejected Tier 0 verdict.
  2. Founder keypair issues a founder_override with result="accepted".
  3. The override verdict's evidence carries overrides = prior_verdict.verdict_hash.
  4. release_pending_verdict with the override settles as "released" (accepted).
"""
from __future__ import annotations

import hashlib
import json
from decimal import Decimal

import pytest

import _bootstrap  # noqa: F401

from core.primitives.identity import Ed25519Keypair
from core.primitives.money import Money
from core.primitives.signer import LocalKeypairSigner

from researcher_loop import (
    PROVIDER_DID,
    REQUESTER_DID,
    _build_fixtures,
)
from ontology import build_inter_org_sla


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


def _make_failing_artifact() -> bytes:
    """Artifact missing required 'result' field -- fails schema validation."""
    return json.dumps({"quality_score": 0.95}).encode("utf-8")


def test_tier3_founder_override_accepted(tmp_path):
    """Tier 0 rejected -> founder_override accepted -> escrow released."""
    ledger, req_kp, prov_kp, oracle = _build_fixtures(
        asset_id="mock-usd",
        ledger_dir=tmp_path / "tier3",
    )

    asset = ledger.adapters.asset_registry.get("mock-usd")
    ledger.fund_account(REQUESTER_DID, Money(Decimal("1.000000"), asset))
    ledger.fund_account(PROVIDER_DID, Money(Decimal("0.500000"), asset))

    sla = build_inter_org_sla(
        requester_did=REQUESTER_DID,
        provider_did=PROVIDER_DID,
        task_scope="tier3-override test",
        asset=asset,
        payment_qty=Decimal("0.001000"),
        penalty_qty=Decimal("0.000500"),
        deliverable_schema=_VALID_SCHEMA,
    )
    # Bind delivery hash before signing so sigs commit to the artifact hash.
    bad_artifact = _make_failing_artifact()
    artifact_hash = hashlib.sha256(bad_artifact).hexdigest()
    sla = sla.with_delivery_hash(artifact_hash)
    sla = sla.sign_as_requester(req_kp).sign_as_provider(prov_kp)

    # Lock escrow.
    handle = ledger.lock_escrow(sla, principal=PROVIDER_DID)

    # Tier 0: rejected.
    tier0_verdict = oracle.evaluate_tier0(sla, bad_artifact)
    assert tier0_verdict.result == "rejected"
    tier0_verdict.verify_signature()

    # Founder keypair -- any Ed25519Keypair works; the identity string is what
    # FOUNDER_PRINCIPALS validates against.
    founder_kp = Ed25519Keypair.generate()

    override_verdict = oracle.founder_override(
        tier0_verdict,
        result="accepted",
        reason="ops discretion -- provider delivered acceptable output verbally",
        founder_signer=LocalKeypairSigner(founder_kp),
        founder_identity="founder",
    )

    # Override verdict assertions.
    assert override_verdict.result == "accepted"
    assert override_verdict.tier == 3
    assert override_verdict.evidence["kind"] == "founder_override"
    assert override_verdict.evidence["overrides"] == tier0_verdict.verdict_hash
    assert override_verdict.evaluator_did == REQUESTER_DID
    override_verdict.verify_signature()

    # Settle with override verdict -- use the same escrow handle.
    receipt = ledger.release_pending_verdict(
        sla=sla,
        handle=handle,
        verdict=override_verdict,
    )
    assert receipt.outcome == "released"

    # Event trail: lock, verdict_issued, founder_override, release_from_verdict.
    events = ledger.all_events()
    kinds = [e.kind for e in events]
    assert kinds == [
        "lock",
        "verdict_issued",
        "founder_override",
        "release_from_verdict",
    ]

    # The founder_override event captures the reason.
    override_event = next(e for e in events if e.kind == "founder_override")
    assert override_event.metadata["reason"].startswith("ops discretion")
    assert override_event.metadata["overrides"] == tier0_verdict.verdict_hash


def test_tier3_override_evidence_carries_prior_hash(tmp_path):
    """Verify evidence.overrides equals prior_verdict.verdict_hash (unit check)."""
    ledger, req_kp, prov_kp, oracle = _build_fixtures(
        asset_id="mock-usd",
        ledger_dir=tmp_path / "tier3-hash",
    )

    asset = ledger.adapters.asset_registry.get("mock-usd")
    ledger.fund_account(REQUESTER_DID, Money(Decimal("1.000000"), asset))
    ledger.fund_account(PROVIDER_DID, Money(Decimal("0.500000"), asset))

    sla = build_inter_org_sla(
        requester_did=REQUESTER_DID,
        provider_did=PROVIDER_DID,
        task_scope="hash chain check",
        asset=asset,
        payment_qty=Decimal("0.001000"),
        penalty_qty=Decimal("0.000500"),
        deliverable_schema=_VALID_SCHEMA,
    )
    bad_artifact = _make_failing_artifact()
    sla = sla.with_delivery_hash(hashlib.sha256(bad_artifact).hexdigest())
    sla = sla.sign_as_requester(req_kp).sign_as_provider(prov_kp)

    tier0 = oracle.evaluate_tier0(sla, bad_artifact)
    assert tier0.result == "rejected"

    founder_kp = Ed25519Keypair.generate()
    override = oracle.founder_override(
        tier0,
        result="accepted",
        reason="chain-check",
        founder_signer=LocalKeypairSigner(founder_kp),
        founder_identity="founder",
    )

    assert override.evidence["overrides"] == tier0.verdict_hash
    # The sla_id and artifact_hash carry forward from the prior verdict.
    assert override.sla_id == tier0.sla_id
    assert override.artifact_hash == tier0.artifact_hash
