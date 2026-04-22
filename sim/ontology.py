"""
Negotiation Ontology — the contracting layer of the inter-agent economy.

V0 Canonical: `InterOrgSLA` (imported from `core.primitives.sla`).
Legacy:       `AgentSLA` / `Bid` / `SignedSLA` — kept for callers that
              predate the currency-agnostic refactor. New code paths
              should flow through `build_inter_org_sla(...)` below.

Why the split:
  The v0 settlement architecture is currency-agnostic: every amount is a
  `Money(Decimal, AssetRef)`, every SLA is an `InterOrgSLA` signed by
  `Ed25519Keypair`s whose DIDs resolve through a `NodeRegistry`. The
  legacy `AgentSLA` schema is float-priced and unsigned, which the new
  ledger rejects. The legacy types remain importable so external demo
  scripts don't break; nothing in the refactored sim uses them.

Economic theory (unchanged): Mechanism design. A well-designed SLA
schema aligns incentives between agents who share no governance layer
or organizational trust. The signing step converts mutual agreement
into a commitment device backed by escrow.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Optional

from pydantic import BaseModel, Field, field_validator

import _bootstrap  # noqa: F401  — side-effect: extends sys.path

from core.primitives.asset import AssetRef
from core.primitives.money import Money
from core.primitives.sla import InterOrgSLA


# ─── Legacy schema (kept for backward compat) ────────────────────────────────

class DataPrivacyBoundary(BaseModel):
    """What data can cross the agent boundary. Legacy shape — InterOrgSLA's
    `deliverable_schema` dict covers the same ground for v0 flows."""
    raw_data_exposed: bool = False
    aggregate_results_only: bool = True
    proof_of_work_only: bool = False
    retention_days: int = 0


class AgentSLA(BaseModel):
    """LEGACY float-priced SLA. Do not use in new code — see
    `build_inter_org_sla` below."""
    sla_id: str
    task_scope: str = Field(..., description="Precise description of deliverable")
    accuracy_requirement: float = Field(..., ge=0.0, le=1.0)
    latency_ms: int = Field(..., gt=0)
    payment_amount: float = Field(..., gt=0)
    penalty_stake: float = Field(..., ge=0)
    data_privacy: DataPrivacyBoundary = Field(default_factory=DataPrivacyBoundary)
    requester_id: str = ""
    created_at: float = Field(default_factory=time.time)

    @field_validator('penalty_stake')
    @classmethod
    def stake_must_be_rational(cls, v, info):
        return v


class Bid(BaseModel):
    """LEGACY. Kept for compat."""
    bid_id: str
    sla_id: str
    bidder_id: str
    offered_price: float = Field(..., gt=0)
    capability_attestation: str = Field(..., description="Why this agent can do this task")
    counter_latency_ms: Optional[int] = None
    submitted_at: float = Field(default_factory=time.time)


class SignedSLA(BaseModel):
    """LEGACY hash-signed SLA. Do not confuse with the Ed25519-signed
    `InterOrgSLA` used by the v0 ledger."""
    sla: AgentSLA
    bid: Bid
    requester_signature: str
    provider_signature: str
    signed_at: float = Field(default_factory=time.time)
    effective_latency_ms: int = 0
    effective_price: float = 0.0


def create_sla(task_scope: str, payment: float, stake: float,
               accuracy: float = 0.95, latency_ms: int = 5000,
               requester_id: str = "agent_a") -> AgentSLA:
    """Legacy factory for an AgentSLA."""
    sla_id = hashlib.sha256(
        f"{task_scope}:{time.time()}".encode()
    ).hexdigest()[:16]
    return AgentSLA(
        sla_id=sla_id,
        task_scope=task_scope,
        accuracy_requirement=accuracy,
        latency_ms=latency_ms,
        payment_amount=payment,
        penalty_stake=stake,
        requester_id=requester_id,
    )


def submit_bid(sla: AgentSLA, bidder_id: str, offered_price: float,
               capability: str,
               counter_latency_ms: Optional[int] = None) -> Bid:
    """Legacy: record a bid against an AgentSLA."""
    bid_id = hashlib.sha256(
        f"{sla.sla_id}:{bidder_id}:{time.time()}".encode()
    ).hexdigest()[:16]
    return Bid(
        bid_id=bid_id,
        sla_id=sla.sla_id,
        bidder_id=bidder_id,
        offered_price=offered_price,
        capability_attestation=capability,
        counter_latency_ms=counter_latency_ms,
    )


def sign_sla(sla: AgentSLA, bid: Bid) -> SignedSLA:
    """Legacy hash-signed SLA construction."""
    requester_sig = hashlib.sha256(
        f"{sla.sla_id}:{sla.requester_id}:{time.time()}".encode()
    ).hexdigest()
    provider_sig = hashlib.sha256(
        f"{sla.sla_id}:{bid.bidder_id}:{time.time()}".encode()
    ).hexdigest()

    effective_latency = bid.counter_latency_ms or sla.latency_ms
    effective_price = bid.offered_price

    return SignedSLA(
        sla=sla,
        bid=bid,
        requester_signature=requester_sig,
        provider_signature=provider_sig,
        effective_latency_ms=effective_latency,
        effective_price=effective_price,
    )


def negotiate(requester_id: str, provider_id: str, task: str,
              payment: float, stake: float) -> tuple[SignedSLA, list[str]]:
    """Legacy full-flow helper (AgentSLA only)."""
    log: list[str] = []

    sla = create_sla(task, payment, stake, requester_id=requester_id)
    log.append(
        f"[REQUEST ] {requester_id} posts task "
        f"| payment={payment:.6f} | stake={stake:.6f}"
    )

    offered_price = payment * 0.95
    bid = submit_bid(
        sla, provider_id, offered_price,
        f"{provider_id} attests capability for: {task[:40]}",
    )
    log.append(
        f"[BID     ] {provider_id} bids {offered_price:.6f} "
        f"(vs asked {payment:.6f})"
    )

    signed = sign_sla(sla, bid)
    log.append(
        f"[SIGNED  ] SLA {sla.sla_id[:8]}... executed "
        f"| effective_price={signed.effective_price:.6f}"
    )

    return signed, log


# ─── V0 canonical: InterOrgSLA helper ────────────────────────────────────────

def _new_sla_id() -> str:
    return "sla-" + uuid.uuid4().hex[:12]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_future_iso(minutes: int = 60) -> str:
    return (
        datetime.now(timezone.utc) + timedelta(minutes=minutes)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_inter_org_sla(
    *,
    requester_did: str,
    provider_did: str,
    task_scope: str,
    asset: AssetRef,
    payment_qty: Decimal,
    penalty_qty: Decimal,
    accuracy: float = 0.95,
    latency_ms: int = 5000,
    deliverable_schema: Optional[dict] = None,
    ttl_minutes: int = 60,
) -> InterOrgSLA:
    """Build an unsigned `InterOrgSLA` for v0 sim flows.

    Thin wrapper over `InterOrgSLA.create(...)` that generates the id,
    nonce, issued_at, expires_at fields and packs `payment` / `penalty_stake`
    as `Money` values in the given asset. The returned SLA is unsigned
    — callers must call `sign_as_requester(...)` and `sign_as_provider(...)`
    before handing it to the ledger.
    """
    schema = deliverable_schema or {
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
    return InterOrgSLA.create(
        sla_id=_new_sla_id(),
        requester_node_did=requester_did,
        provider_node_did=provider_did,
        task_scope=task_scope,
        deliverable_schema=schema,
        accuracy_requirement=accuracy,
        latency_ms=latency_ms,
        payment=Money(payment_qty, asset),
        penalty_stake=Money(penalty_qty, asset),
        nonce=InterOrgSLA.new_nonce(),
        issued_at=_utc_now_iso(),
        expires_at=_utc_future_iso(ttl_minutes),
    )


__all__ = [
    # Legacy
    "AgentSLA",
    "Bid",
    "SignedSLA",
    "DataPrivacyBoundary",
    "create_sla",
    "submit_bid",
    "sign_sla",
    "negotiate",
    # V0 canonical
    "InterOrgSLA",
    "build_inter_org_sla",
]
