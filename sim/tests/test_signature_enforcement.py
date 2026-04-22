"""Signature enforcement at the ledger boundary.

Scenarios:
  - Unsigned SLA -> Ledger.lock_escrow raises SignatureError.
  - SLA signed with an attacker keypair but claiming a registered DID
    -> SignatureError (Sybil defense).
  - SLA whose DIDs are not registered -> SignatureError ("unknown
    counterparty").
  - Tampered SLA (reconstructed with different amount) -> signature
    verification fails.
  - Round-trip: to_dict -> from_dict (with AssetRegistry) preserves
    signatures.
  - Replay defense: a second lock_escrow call against the same
    (fully-signed) SLA raises EscrowStateError("nonce replay detected").
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

import _bootstrap  # noqa: F401

from core.primitives.exceptions import EscrowStateError, SignatureError
from core.primitives.money import Money
from core.primitives.sla import InterOrgSLA


REQUESTER_DID = "did:companyos:test-requester"
PROVIDER_DID = "did:companyos:test-provider"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _future_iso(minutes: int = 60) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _mk_sla(mock_usd, **overrides) -> InterOrgSLA:
    base = dict(
        sla_id="sla-sig-test-1",
        requester_node_did=REQUESTER_DID,
        provider_node_did=PROVIDER_DID,
        task_scope="sig enforcement test",
        deliverable_schema={},
        accuracy_requirement=0.9,
        latency_ms=100,
        payment=Money(Decimal("0.001000"), mock_usd),
        penalty_stake=Money(Decimal("0.000500"), mock_usd),
        nonce=InterOrgSLA.new_nonce(),
        issued_at=_now_iso(),
        expires_at=_future_iso(),
    )
    base.update(overrides)
    return InterOrgSLA.create(**base)


def test_unsigned_sla_rejected(ledger, mock_usd):
    sla = _mk_sla(mock_usd)
    with pytest.raises(SignatureError, match="Requester signature missing"):
        ledger.lock_escrow(sla, principal=PROVIDER_DID)


def test_partial_signed_sla_rejected(
    ledger, mock_usd, requester_keypair
):
    sla = _mk_sla(mock_usd).sign_as_requester(requester_keypair)
    with pytest.raises(SignatureError, match="Provider signature missing"):
        ledger.lock_escrow(sla, principal=PROVIDER_DID)


def test_sybil_signature_rejected(
    ledger, mock_usd, requester_keypair, attacker_keypair
):
    """Attacker signs as the provider using a keypair whose pubkey is
    NOT the registered pubkey for PROVIDER_DID."""
    sla = _mk_sla(mock_usd)
    sla = sla.sign_as_requester(requester_keypair)
    sla = sla.sign_as_provider(attacker_keypair)  # wrong kp
    with pytest.raises(SignatureError, match="does not match registered pubkey"):
        ledger.lock_escrow(sla, principal=PROVIDER_DID)


def test_unknown_counterparty_rejected(
    adapter_registry_usd, event_ledger, node_registry,
    mock_usd, requester_keypair, provider_keypair,
):
    """DIDs that are NOT in the NodeRegistry surface as SignatureError
    with an 'unknown counterparty' message."""
    from ledger import Ledger

    # Node registry is empty — neither DID has been registered.
    ledger = Ledger(
        adapter_registry=adapter_registry_usd,
        event_ledger=event_ledger,
        node_registry=node_registry,
    )
    sla = _mk_sla(mock_usd)
    sla = sla.sign_as_requester(requester_keypair).sign_as_provider(provider_keypair)
    with pytest.raises(SignatureError, match="unknown counterparty"):
        ledger.lock_escrow(sla, principal=PROVIDER_DID)


def test_tampered_sla_fails_verification(
    mock_usd, registered_nodes, requester_keypair, provider_keypair,
):
    """Reconstructing the SLA with a different payment amount (but the
    old signatures) fails crypto verification — canonical bytes changed."""
    # Pick a fixed nonce & timestamp so the only difference is payment.
    fixed_nonce = InterOrgSLA.new_nonce()
    issued = _now_iso()
    expires = _future_iso()

    original = InterOrgSLA.create(
        sla_id="sla-tamper-1",
        requester_node_did=REQUESTER_DID,
        provider_node_did=PROVIDER_DID,
        task_scope="tamper",
        deliverable_schema={},
        accuracy_requirement=0.9,
        latency_ms=100,
        payment=Money(Decimal("0.001000"), mock_usd),
        penalty_stake=Money(Decimal("0.000500"), mock_usd),
        nonce=fixed_nonce,
        issued_at=issued,
        expires_at=expires,
    )
    signed = original.sign_as_requester(requester_keypair).sign_as_provider(
        provider_keypair
    )

    # Reconstruct with a DIFFERENT payment amount, then graft the old sigs on.
    tampered_base = InterOrgSLA.create(
        sla_id="sla-tamper-1",
        requester_node_did=REQUESTER_DID,
        provider_node_did=PROVIDER_DID,
        task_scope="tamper",
        deliverable_schema={},
        accuracy_requirement=0.9,
        latency_ms=100,
        payment=Money(Decimal("0.999999"), mock_usd),   # CHANGED
        penalty_stake=Money(Decimal("0.000500"), mock_usd),
        nonce=fixed_nonce,
        issued_at=issued,
        expires_at=expires,
    )
    import dataclasses
    tampered = dataclasses.replace(
        tampered_base,
        requester_signature=signed.requester_signature,
        provider_signature=signed.provider_signature,
    )
    with pytest.raises(SignatureError, match="cryptographic verification"):
        tampered.verify_signatures(registry=registered_nodes)


def test_round_trip_to_dict_from_dict_preserves_signatures(
    asset_registry, mock_usd, registered_nodes,
    requester_keypair, provider_keypair,
):
    """to_dict + from_dict(registry) round-trips signed SLAs, and the
    recovered SLA still verifies against the same NodeRegistry."""
    sla = _mk_sla(mock_usd)
    signed = sla.sign_as_requester(requester_keypair).sign_as_provider(
        provider_keypair
    )
    signed.verify_signatures(registry=registered_nodes)  # baseline

    payload = signed.to_dict()
    recovered = InterOrgSLA.from_dict(payload, asset_registry)
    recovered.verify_signatures(registry=registered_nodes)
    # to_dict round-trip equality on canonical bytes
    assert recovered.canonical_bytes() == signed.canonical_bytes()


def test_nonce_replay_rejected(
    ledger, mock_usd, requester_keypair, provider_keypair,
):
    """Submitting the same fully-signed SLA to lock_escrow twice: second
    call raises EscrowStateError('nonce replay detected')."""
    sla = _mk_sla(mock_usd)
    signed = sla.sign_as_requester(requester_keypair).sign_as_provider(
        provider_keypair
    )

    # Provider needs balance to lock. Fund them.
    ledger.fund_account(
        PROVIDER_DID, Money(Decimal("1.000000"), mock_usd)
    )

    handle = ledger.lock_escrow(signed, principal=PROVIDER_DID)
    assert handle is not None

    with pytest.raises(EscrowStateError, match="nonce replay detected"):
        ledger.lock_escrow(signed, principal=PROVIDER_DID)
