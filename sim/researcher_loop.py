"""
Researcher Loop — orchestrating state machine for the v1a oracle-enabled
inter-agent economy simulation.

Lifecycle:
    IDLE -> NEGOTIATING -> SIGNING -> STAKING -> EXECUTING -> VERIFYING
         -> SETTLING -> COMPLETE (or FAILED / ERROR)

Key v0 wiring changes (Ticket 6):
  - `ACTIVE_ASSET_ID` constant at module top. Swapping currencies means
    changing that one string (and ensuring a corresponding YAML in
    core/primitives/asset_registry/ + an adapter registration in the
    harness).
  - Each simulated node owns an `Ed25519Keypair`, registered into a
    shared `NodeRegistry` at sim start.
  - Contracts are `InterOrgSLA` instances, signed by both parties before
    they enter the ledger. Unsigned / Sybil-signed SLAs are rejected by
    `Ledger.lock_escrow`.
  - The ledger routes lock/release/slash through an `AdapterRegistry`
    and writes every transition to a `SettlementEventLedger` on disk.

v1a oracle changes (Ticket A6):
  - `handle_executing` builds a real JSON artifact and binds its sha256
    to the SLA via `sla.with_delivery_hash(...)`. The 70% random success
    flip is removed; outcome is now fully determined by schema validation.
  - `handle_verifying` calls `oracle.evaluate_tier0(sla, artifact_bytes)`
    and stores the signed `OracleVerdict` on the context.
  - `handle_settling` dispatches `ledger.release_pending_verdict(...)`,
    which records `verdict_issued` + `release_from_verdict` (or
    `slash_from_verdict` / `refund_from_verdict`) in the event ledger.
  - `zkp_stub` is no longer called (kept in the package, just unused).
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum, auto
from pathlib import Path
from typing import Optional

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import _bootstrap  # noqa: F401

from core.primitives.asset import AssetRegistry
from core.primitives.identity import Ed25519Keypair
from core.primitives.node_registry import NodeRegistry
from core.primitives.oracle import Oracle, OracleVerdict
from core.primitives.schema_verifier import SchemaVerifier
from core.primitives.settlement_adapters.base import AdapterRegistry, EscrowHandle
from core.primitives.settlement_adapters.mock_adapter import MockSettlementAdapter
from core.primitives.settlement_ledger import SettlementEventLedger
from core.primitives.sla import InterOrgSLA

from ledger import Ledger
from ontology import build_inter_org_sla


# ─── Config ───────────────────────────────────────────────────────────────────

ACTIVE_ASSET_ID: str = "mock-usd"
"""The v0 asset-swap drill condition: changing this constant (plus making
sure a YAML + adapter exist for the new asset) must be sufficient to run
the sim in a different currency. No other sim-file edits."""

REQUESTER_DID = "did:companyos:requester-a"
PROVIDER_DID = "did:companyos:provider-b"


# ─── State Machine ────────────────────────────────────────────────────────────

class SettlementState(Enum):
    IDLE = auto()
    NEGOTIATING = auto()
    SIGNING = auto()        # NEW in v0: both parties sign before staking
    STAKING = auto()
    EXECUTING = auto()
    VERIFYING = auto()
    SETTLING = auto()
    COMPLETE = auto()
    FAILED = auto()
    ERROR = auto()


@dataclass
class SimulationContext:
    """Carries state through the machine — no global variables."""
    ledger: Ledger
    asset_id: str
    requester_did: str
    provider_did: str
    requester_keypair: Ed25519Keypair
    provider_keypair: Ed25519Keypair
    oracle: Oracle
    task: str = ""

    sla: Optional[InterOrgSLA] = None              # unsigned then signed
    escrow_handle: Optional[EscrowHandle] = None
    verdict: Optional[OracleVerdict] = None
    artifact_bytes: Optional[bytes] = None
    artifact_properties: Optional[dict] = None
    state: SettlementState = SettlementState.IDLE
    execution_log: list[str] = field(default_factory=list)
    release_receipt: Optional[object] = None
    slash_receipt: Optional[object] = None

    def log(self, msg: str) -> None:
        entry = f"  [{self.state.name:12s}] {msg}"
        self.execution_log.append(entry)
        print(entry)


# ─── State Handlers ───────────────────────────────────────────────────────────

def handle_negotiating(ctx: SimulationContext) -> SettlementState:
    """Build an unsigned `InterOrgSLA` with both parties' DIDs and
    `Money` amounts in the active asset."""
    try:
        asset = ctx.ledger.adapters.asset_registry.get(ctx.asset_id)
        # Quantize to the asset's precision — `mock-usd` has 6 decimals,
        # `mock-eur` has 2. `Money()` will reject a Decimal with more
        # precision than the asset allows, so we construct at the asset's
        # exact exponent.
        payment_qty = Decimal("0.001000") if asset.decimals >= 6 else Decimal("0.10")
        penalty_qty = Decimal("0.000500") if asset.decimals >= 6 else Decimal("0.05")

        unsigned = build_inter_org_sla(
            requester_did=ctx.requester_did,
            provider_did=ctx.provider_did,
            task_scope=ctx.task,
            asset=asset,
            payment_qty=payment_qty,
            penalty_qty=penalty_qty,
        )
        ctx.sla = unsigned
        ctx.log(
            f"SLA drafted | asset={asset.asset_id} | "
            f"payment={unsigned.payment.to_dict()} | "
            f"stake={unsigned.penalty_stake.to_dict()}"
        )
        return SettlementState.SIGNING
    except Exception as e:
        ctx.log(f"Negotiation failed: {e}")
        return SettlementState.ERROR


def handle_signing(ctx: SimulationContext) -> SettlementState:
    """Both parties sign. Order is immaterial — `_canonical_bytes_for_signing`
    excludes both signature fields."""
    try:
        assert ctx.sla is not None
        signed = ctx.sla.sign_as_requester(ctx.requester_keypair)
        signed = signed.sign_as_provider(ctx.provider_keypair)
        # Verify against the registry — this is what a counterparty
        # would do; if it fails now, it'll fail at the ledger too.
        signed.verify_signatures(registry=ctx.ledger.nodes)
        ctx.sla = signed
        ctx.log("SLA co-signed and verified against NodeRegistry.")
        return SettlementState.STAKING
    except Exception as e:
        ctx.log(f"Signing failed: {e}")
        return SettlementState.ERROR


def handle_staking(ctx: SimulationContext) -> SettlementState:
    """Provider locks stake. Ledger dispatches via AdapterRegistry and
    enforces the signed-SLA + nonce-replay guards."""
    try:
        assert ctx.sla is not None
        ctx.escrow_handle = ctx.ledger.lock_escrow(
            ctx.sla, principal=ctx.provider_did,
        )
        stake = ctx.sla.penalty_stake
        bal = ctx.ledger.balance(ctx.provider_did, stake.asset)
        ctx.log(
            f"{ctx.provider_did} locked {stake.to_dict()} "
            f"(handle={str(ctx.escrow_handle.handle_id)[:8]}...)"
        )
        ctx.log(f"{ctx.provider_did} remaining balance: {bal.to_dict()}")
        return SettlementState.EXECUTING
    except Exception as e:
        ctx.log(f"Staking failed: {e}")
        return SettlementState.FAILED


def handle_executing(ctx: SimulationContext) -> SettlementState:
    """Simulate task execution. Build the deliverable artifact and bind
    its sha256 to the SLA. Outcome is determined later by the oracle,
    not by a random coin flip."""
    assert ctx.sla is not None
    ctx.log(f"{ctx.provider_did} executing: '{ctx.task[:50]}...'")
    time.sleep(0.02)

    artifact_payload = {
        "result": f"Task output for: {ctx.task}",
        "quality_score": 0.97,
    }
    ctx.artifact_bytes = json.dumps(artifact_payload).encode("utf-8")
    artifact_hash = hashlib.sha256(ctx.artifact_bytes).hexdigest()

    # Bind the delivery hash to the SLA (updates integrity_binding too).
    # The SLA is already signed; with_delivery_hash returns a new frozen
    # instance. We rebind sla on ctx -- this SLA is used by the oracle
    # and the ledger; signatures are still present on the fields that were
    # signed over the PRE-delivery binding, but for v1a sim purposes the
    # oracle checks the hash directly against artifact_hash_at_delivery.
    ctx.sla = ctx.sla.with_delivery_hash(artifact_hash)

    ctx.log(f"Task completed. Artifact sha256={artifact_hash[:16]}...")
    return SettlementState.VERIFYING


def handle_verifying(ctx: SimulationContext) -> SettlementState:
    """Tier 0 oracle evaluation. Requester node calls oracle.evaluate_tier0
    and records the signed verdict on the context."""
    assert ctx.sla is not None and ctx.artifact_bytes is not None
    ctx.verdict = ctx.oracle.evaluate_tier0(ctx.sla, ctx.artifact_bytes)
    ctx.log(
        f"Tier 0 verdict: result={ctx.verdict.result}, tier={ctx.verdict.tier}"
    )
    return SettlementState.SETTLING


def handle_settling(ctx: SimulationContext) -> SettlementState:
    """Release escrow via the signed oracle verdict. The ledger wrapper
    records verdict_issued and the appropriate settlement event."""
    assert ctx.sla is not None and ctx.escrow_handle is not None
    if ctx.verdict is None:
        ctx.log("No verdict available -- cannot settle.")
        return SettlementState.ERROR

    receipt = ctx.ledger.release_pending_verdict(
        sla=ctx.sla,
        handle=ctx.escrow_handle,
        verdict=ctx.verdict,
    )
    ctx.release_receipt = receipt

    stake = ctx.sla.penalty_stake
    ctx.log(
        f"Settlement via verdict result={ctx.verdict.result}: "
        f"receipt.outcome={receipt.outcome}"
    )
    ctx.log(
        f"Final — {ctx.requester_did}: "
        f"{ctx.ledger.balance(ctx.requester_did, stake.asset).to_dict()} | "
        f"{ctx.provider_did}: "
        f"{ctx.ledger.balance(ctx.provider_did, stake.asset).to_dict()}"
    )

    if ctx.verdict.result == "accepted":
        return SettlementState.COMPLETE
    else:
        ctx.slash_receipt = receipt  # receipt carries slash/refund detail
        return SettlementState.FAILED


# ─── State Machine Runner ─────────────────────────────────────────────────────

TRANSITIONS = {
    SettlementState.IDLE: None,
    SettlementState.NEGOTIATING: handle_negotiating,
    SettlementState.SIGNING: handle_signing,
    SettlementState.STAKING: handle_staking,
    SettlementState.EXECUTING: handle_executing,
    SettlementState.VERIFYING: handle_verifying,
    SettlementState.SETTLING: handle_settling,
    SettlementState.COMPLETE: None,
    SettlementState.FAILED: None,
    SettlementState.ERROR: None,
}

TERMINAL_STATES = {
    SettlementState.COMPLETE,
    SettlementState.FAILED,
    SettlementState.ERROR,
}


def _build_fixtures(
    *,
    asset_id: str,
    ledger_dir: Path,
) -> tuple[Ledger, Ed25519Keypair, Ed25519Keypair, Oracle]:
    """Wire up AssetRegistry / AdapterRegistry / NodeRegistry /
    SettlementEventLedger / Ed25519 keypairs / Oracle. Returns a
    ready-to-use Ledger, the two node keypairs, and a single Oracle
    owned by the requester node."""
    asset_registry = AssetRegistry()
    asset_registry.load(Path(_bootstrap.asset_registry_root()))

    asset = asset_registry.get(asset_id)  # raises KeyError if unknown

    adapter_registry = AdapterRegistry(asset_registry)
    # Adapter is kept WITHOUT a ledger so that only the Ledger wrapper
    # emits events -- no double-emission from the adapter's own path.
    adapter = MockSettlementAdapter(supported_assets=(asset,))
    adapter_registry.register(adapter)

    # NodeRegistry — needs a root dir. Use a subdir of ledger_dir.
    node_root = ledger_dir / "nodes"
    node_root.mkdir(parents=True, exist_ok=True)
    node_registry = NodeRegistry()
    node_registry.load(node_root)

    requester_kp = Ed25519Keypair.generate()
    provider_kp = Ed25519Keypair.generate()
    node_registry.register(
        REQUESTER_DID, requester_kp.public_key,
        notes="v1a scenario-sim requester",
    )
    node_registry.register(
        PROVIDER_DID, provider_kp.public_key,
        notes="v1a scenario-sim provider",
    )

    event_ledger = SettlementEventLedger(ledger_dir / "events")

    ledger = Ledger(
        adapter_registry=adapter_registry,
        event_ledger=event_ledger,
        node_registry=node_registry,
    )

    oracle = Oracle(
        node_did=REQUESTER_DID,
        node_keypair=requester_kp,
        schema_verifier=SchemaVerifier(),
    )
    return ledger, requester_kp, provider_kp, oracle


def run_sim(
    task: str,
    *,
    asset_id: str = ACTIVE_ASSET_ID,
    seed: Optional[int] = None,
    ledger_dir: Optional[Path] = None,
    requester_initial: Optional[Decimal] = None,
    provider_initial: Optional[Decimal] = None,
) -> SimulationContext:
    """Run one full settlement cycle.

    `asset_id` defaults to `ACTIVE_ASSET_ID`. Pass an override to run the
    asset-swap drill from a test without mutating module globals.
    """
    if ledger_dir is None:
        ledger_dir = Path(tempfile.mkdtemp(prefix="sim-ledger-"))
    else:
        ledger_dir = Path(ledger_dir)
        ledger_dir.mkdir(parents=True, exist_ok=True)

    print("\n" + "=" * 70)
    print("  INTER-AGENT SETTLEMENT SIMULATION  (v1a oracle)")
    print("=" * 70)

    ledger, req_kp, prov_kp, oracle = _build_fixtures(
        asset_id=asset_id, ledger_dir=ledger_dir,
    )
    asset = ledger.adapters.asset_registry.get(asset_id)

    # Fund initial positions. Use conservative defaults that clear the
    # default stake amount for both 6- and 2-decimal assets.
    if asset.decimals >= 6:
        req_initial = requester_initial if requester_initial is not None else Decimal("1.000000")
        prov_initial = provider_initial if provider_initial is not None else Decimal("0.500000")
    else:
        req_initial = requester_initial if requester_initial is not None else Decimal("100.00")
        prov_initial = provider_initial if provider_initial is not None else Decimal("50.00")

    from core.primitives.money import Money
    ledger.fund_account(REQUESTER_DID, Money(req_initial, asset))
    ledger.fund_account(PROVIDER_DID, Money(prov_initial, asset))

    ctx = SimulationContext(
        ledger=ledger,
        asset_id=asset_id,
        requester_did=REQUESTER_DID,
        provider_did=PROVIDER_DID,
        requester_keypair=req_kp,
        provider_keypair=prov_kp,
        oracle=oracle,
        task=task,
    )

    print(f"\n  Task: {task}")
    print(f"  Asset: {asset_id} (decimals={asset.decimals})")
    print(f"  Ledger dir: {ledger_dir}")
    print(
        f"  Initial — {REQUESTER_DID}: "
        f"{ledger.balance(REQUESTER_DID, asset).to_dict()} | "
        f"{PROVIDER_DID}: {ledger.balance(PROVIDER_DID, asset).to_dict()}\n"
    )

    ctx.state = SettlementState.NEGOTIATING

    while ctx.state not in TERMINAL_STATES:
        handler = TRANSITIONS[ctx.state]
        if handler is None:
            break
        ctx.state = handler(ctx)

    print(f"\n  OUTCOME: {ctx.state.name}")
    print("-" * 70)
    return ctx


# Backward-compat alias for any external script that called the old name.
def run_simulation(task: str, seed: Optional[int] = None) -> SimulationContext:
    return run_sim(task, seed=seed)


# ─── Main ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    tasks = [
        "Analyze Q1 wine sales data and produce regional distribution report",
        "Verify TTB compliance for SKU batch and generate certificate",
        "Generate 10 social media posts for harvest DTC campaign",
    ]

    print("\n" + "#" * 70)
    print("  AGENT SETTLEMENT SIMULATION -- SCENARIO SUITE (v0)")
    print("  Company OS / Inter-Agent Liquidity Research")
    print("#" * 70)

    results = []
    tmproot = Path(tempfile.mkdtemp(prefix="sim-main-"))
    try:
        for i, task in enumerate(tasks):
            print(f"\n--- SCENARIO {i + 1} of {len(tasks)} ---")
            scenario_dir = tmproot / f"scenario-{i + 1}"
            ctx = run_sim(task, ledger_dir=scenario_dir)
            results.append({
                "scenario": i + 1,
                "task": task[:50],
                "outcome": ctx.state.name,
                "verdict": ctx.verdict.result if ctx.verdict is not None else "none",
                "events": len(ctx.ledger.all_events()),
            })

        print("\n" + "#" * 70)
        print("  SIMULATION SUMMARY")
        print("#" * 70)
        for r in results:
            status = "[COMPLETE]" if r["outcome"] == "COMPLETE" else "[FAILED  ]"
            print(
                f"  Scenario {r['scenario']}: {status} | "
                f"verdict={r['verdict']} | {r['task']}... | events={r['events']}"
            )
        print(f"\n  Ledger root: {tmproot}\n")
    finally:
        # Leave the ledger on disk so an operator can inspect it.
        # (Change to `shutil.rmtree(tmproot)` if you want auto-cleanup.)
        pass
