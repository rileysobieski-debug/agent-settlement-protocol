"""
Settlement Ledger — v0 currency-agnostic wrapper around AdapterRegistry.

Economic theory (unchanged): Credible commitment. Escrow + slashing
transforms voluntary promises into binding commitments.

Implementation (refactored for Ticket 6 of the currency-agnostic plan):
  - All amounts are `Money(Decimal, AssetRef)`, never bare float.
  - Every lock / release / slash is dispatched through
    `AdapterRegistry.adapter_for(money.asset)` — the ledger never picks
    the settlement backend directly.
  - Every state transition is recorded in a `SettlementEventLedger`
    (JSONL + markdown on disk) with requester/provider DIDs attached.
  - Nonce replay is enforced *at the adapter* — the adapter raises
    `EscrowStateError("nonce replay detected")` on reuse; the ledger
    propagates.
  - `lock_escrow` REFUSES to lock against an unsigned SLA.
    `verify_signatures(registry=node_registry)` must pass before funds
    move. Sybil defense is inherited from `InterOrgSLA`: a keypair
    signing for a DID whose registered pubkey is different surfaces as
    `SignatureError`.

The adapter owns balance state (it already has the right abstraction for
fund / balance / lock / release / slash). The ledger is pure routing +
policy enforcement + audit trail.
"""
from __future__ import annotations

from decimal import Decimal
from typing import Optional

import _bootstrap  # noqa: F401

from core.primitives.exceptions import SignatureError
from core.primitives.money import Money
from core.primitives.node_registry import NodeRegistry
from core.primitives.oracle import OracleVerdict
from core.primitives.settlement_adapters.base import (
    AdapterRegistry,
    EscrowHandle,
    SettlementReceipt,
)
from core.primitives.settlement_adapters.mock_adapter import MockSettlementAdapter
from core.primitives.settlement_ledger import (
    SettlementEvent,
    SettlementEventLedger,
)
from core.primitives.sla import InterOrgSLA


class Ledger:
    """Currency-agnostic settlement ledger for the scenario sim.

    Dispatches all money-moving ops through an `AdapterRegistry`,
    records every state transition in a `SettlementEventLedger`, and
    enforces that the SLA backing a `lock_escrow` call is signed by
    both parties and verifiable against the paired `NodeRegistry`.
    """

    def __init__(
        self,
        *,
        adapter_registry: AdapterRegistry,
        event_ledger: SettlementEventLedger,
        node_registry: NodeRegistry,
    ) -> None:
        self.adapters = adapter_registry
        self.events = event_ledger
        self.nodes = node_registry
        # Track SLAs whose lock we've already enforced, so a second
        # lock against the same nonce surfaces via the adapter's
        # replay guard (belt-and-suspenders — the adapter check is
        # the authoritative one).
        self._locked_nonces: set[str] = set()

    # ------------------------------------------------------------------
    # Balance helpers
    # ------------------------------------------------------------------
    def fund_account(self, principal: str, amount: Money) -> Money:
        """Credit `principal` with `amount`. Delegates to the MockSettlementAdapter
        helper; raises if the adapter does not support `fund`."""
        adapter = self.adapters.adapter_for(amount.asset)
        fund = getattr(adapter, "fund", None)
        if fund is None:
            raise RuntimeError(
                f"adapter {type(adapter).__name__} does not support fund()"
            )
        fund(principal, amount)
        return adapter.balance(principal, amount.asset)

    def balance(self, principal: str, asset) -> Money:
        adapter = self.adapters.adapter_for(asset)
        return adapter.balance(principal, asset)

    # ------------------------------------------------------------------
    # Signed-SLA enforcement
    # ------------------------------------------------------------------
    def _require_fully_signed(self, sla: InterOrgSLA) -> None:
        """Raise SignatureError unless the SLA is signed by both parties
        AND verifies against the bound NodeRegistry."""
        if sla.requester_signature is None:
            raise SignatureError("Requester signature missing")
        if sla.provider_signature is None:
            raise SignatureError("Provider signature missing")
        # `verify_signatures(registry=...)` raises SignatureError on any
        # failure; we just let it propagate.
        sla.verify_signatures(registry=self.nodes)

    # ------------------------------------------------------------------
    # Lock
    # ------------------------------------------------------------------
    def lock_escrow(
        self,
        sla: InterOrgSLA,
        *,
        principal: str,
        amount: Optional[Money] = None,
    ) -> EscrowHandle:
        """Lock `amount` (defaulting to `sla.penalty_stake`) under the SLA.

        Refuses to move funds unless both signatures are present AND
        resolvable through the NodeRegistry. Nonce-replay defense is
        inherited from the adapter's `_consumed_nonces` set.
        """
        self._require_fully_signed(sla)
        lock_amount = amount if amount is not None else sla.penalty_stake

        adapter = self.adapters.adapter_for(lock_amount.asset)
        # lock(...) will raise EscrowStateError("nonce replay detected")
        # if `sla.nonce` has already been consumed.
        lock_kwargs = {"nonce": sla.nonce}
        # MockSettlementAdapter accepts `principal` kwarg; real adapters
        # won't. The mock is the only backend in v0 so this is fine.
        if isinstance(adapter, MockSettlementAdapter):
            lock_kwargs["principal"] = principal
        handle = adapter.lock(lock_amount, sla.sla_id, **lock_kwargs)

        self._locked_nonces.add(sla.nonce)

        # Record a lock event with real DIDs (the adapter's default
        # `principals` dict has blanks; this entry is the richer one
        # Ticket 9's docstring anticipated).
        self.events.record(
            SettlementEvent(
                kind="lock",
                handle_id=str(handle.handle_id),
                asset_id=lock_amount.asset.asset_id,
                amount_quantity_str=f"{lock_amount.quantity:f}",
                sla_id=sla.sla_id,
                principals={
                    "requester_did": sla.requester_node_did,
                    "provider_did": sla.provider_node_did,
                    "counterparty_pubkey_hex": (
                        sla.provider_signature.signer.bytes_hex
                        if sla.provider_signature is not None
                        else ""
                    ),
                },
                outcome_receipt=None,
                metadata={
                    "locker": principal,
                    "nonce": sla.nonce,
                    "integrity_binding": sla.integrity_binding,
                },
            )
        )
        return handle

    # ------------------------------------------------------------------
    # Release
    # ------------------------------------------------------------------
    def release_escrow(
        self,
        sla: InterOrgSLA,
        handle: EscrowHandle,
        *,
        to: str,
    ) -> SettlementReceipt:
        """Release the escrow to `to`. Audit-trail event gets the DIDs."""
        adapter = self.adapters.adapter_for(handle.asset)
        receipt = adapter.release(handle, to)
        self.events.record(
            SettlementEvent(
                kind="release",
                handle_id=str(handle.handle_id),
                asset_id=handle.asset.asset_id,
                amount_quantity_str=f"{handle.locked_amount.quantity:f}",
                sla_id=sla.sla_id,
                principals={
                    "requester_did": sla.requester_node_did,
                    "provider_did": sla.provider_node_did,
                    "counterparty_pubkey_hex": (
                        sla.provider_signature.signer.bytes_hex
                        if sla.provider_signature is not None
                        else ""
                    ),
                },
                outcome_receipt=receipt.to_dict(),
                metadata={"to": to},
            )
        )
        return receipt

    # ------------------------------------------------------------------
    # Slash
    # ------------------------------------------------------------------
    def slash(
        self,
        sla: InterOrgSLA,
        handle: EscrowHandle,
        *,
        percent: int,
        beneficiary: Optional[str] = None,
    ) -> SettlementReceipt:
        """Slash `percent`% of the escrow. `beneficiary=None` burns."""
        adapter = self.adapters.adapter_for(handle.asset)
        receipt = adapter.slash(handle, percent, beneficiary)
        self.events.record(
            SettlementEvent(
                kind="slash",
                handle_id=str(handle.handle_id),
                asset_id=handle.asset.asset_id,
                amount_quantity_str=f"{handle.locked_amount.quantity:f}",
                sla_id=sla.sla_id,
                principals={
                    "requester_did": sla.requester_node_did,
                    "provider_did": sla.provider_node_did,
                    "counterparty_pubkey_hex": (
                        sla.provider_signature.signer.bytes_hex
                        if sla.provider_signature is not None
                        else ""
                    ),
                },
                outcome_receipt=receipt.to_dict(),
                metadata={
                    "beneficiary": beneficiary or "",
                    "percent": percent,
                },
            )
        )
        return receipt

    # ------------------------------------------------------------------
    # Transfer (currency-agnostic payment helper for sim use)
    # ------------------------------------------------------------------
    def transfer(
        self,
        *,
        from_principal: str,
        to_principal: str,
        amount: Money,
    ) -> None:
        """Move `amount` from one balance slot to another, in the same
        asset. Not a ledger-audit event — sim flows use this to settle
        the payment leg after escrow release.

        Implementation rationale: the MockSettlementAdapter exposes its
        internal balance dict; we debit/credit directly rather than
        inventing a new escrow cycle just for the payment half.
        """
        adapter = self.adapters.adapter_for(amount.asset)
        if not isinstance(adapter, MockSettlementAdapter):
            raise RuntimeError(
                "transfer() is only implemented for MockSettlementAdapter in v0"
            )
        src_key = (from_principal, amount.asset.asset_id)
        dst_key = (to_principal, amount.asset.asset_id)
        src = adapter.balances.get(src_key, Money.zero(amount.asset))
        if src.quantity < amount.quantity:
            raise ValueError(
                f"insufficient balance for {from_principal!r}: "
                f"have {src.to_dict()}, need {amount.to_dict()}"
            )
        adapter.balances[src_key] = src - amount
        dst = adapter.balances.get(dst_key, Money.zero(amount.asset))
        adapter.balances[dst_key] = dst + amount

    # ------------------------------------------------------------------
    # Verdict-based settlement
    # ------------------------------------------------------------------
    def release_pending_verdict(
        self,
        sla: InterOrgSLA,
        handle: EscrowHandle,
        verdict: OracleVerdict,
    ) -> SettlementReceipt:
        """Settle an escrow via a signed OracleVerdict.

        Records a `verdict_issued` event and then the appropriate
        settlement event (`release_from_verdict`, `slash_from_verdict`,
        or `refund_from_verdict`) directly into `self.events`. The
        adapter is kept WITHOUT a ledger (its `_ledger` is None) so no
        duplicate events are emitted by the adapter's `_record_event` path.

        For Tier 3 founder-override verdicts, a `founder_override` event
        is also recorded between `verdict_issued` and the settlement event.

        The `verdict` dict is stored in full in the `verdict_issued` event
        metadata so the replay test can reconstruct and re-verify signatures
        directly from disk.
        """
        # Derive the SIG principals once.
        counterparty_pubkey_hex = (
            sla.provider_signature.signer.bytes_hex
            if sla.provider_signature is not None
            else ""
        )
        principals = {
            "requester_did": sla.requester_node_did,
            "provider_did": sla.provider_node_did,
            "counterparty_pubkey_hex": counterparty_pubkey_hex,
        }

        # Validate signature before any balance movement.
        verdict.verify_signature()

        # Record verdict_issued -- full verdict dict for replay test.
        self.events.record(
            SettlementEvent(
                kind="verdict_issued",
                handle_id=str(handle.handle_id),
                asset_id=handle.asset.asset_id,
                amount_quantity_str=f"{handle.locked_amount.quantity:f}",
                sla_id=sla.sla_id,
                principals=principals,
                outcome_receipt=None,
                metadata={"verdict": verdict.to_dict()},
            )
        )

        # For Tier 3 founder-override, emit a separate founder_override event.
        if (
            verdict.tier == 3
            and verdict.evidence.get("kind") == "founder_override"
        ):
            self.events.record(
                SettlementEvent(
                    kind="founder_override",
                    handle_id=str(handle.handle_id),
                    asset_id=handle.asset.asset_id,
                    amount_quantity_str=f"{handle.locked_amount.quantity:f}",
                    sla_id=sla.sla_id,
                    principals=principals,
                    outcome_receipt=None,
                    metadata={
                        "founder_identity": verdict.evidence.get("founder_identity", ""),
                        "reason": verdict.evidence.get("reason", ""),
                        "overrides": verdict.evidence.get("overrides", ""),
                    },
                )
            )

        # Dispatch adapter call (adapter._ledger is None so no double-emit).
        adapter = self.adapters.adapter_for(handle.asset)
        receipt = adapter.release_pending_verdict(
            handle,
            verdict,
            expected_artifact_hash=sla.artifact_hash_at_delivery,
            requester_did=sla.requester_node_did,
            provider_did=sla.provider_node_did,
        )

        # Determine settlement event kind from verdict result.
        result = verdict.result
        if result == "accepted":
            kind = "release_from_verdict"
        elif result == "rejected":
            kind = "slash_from_verdict"
        else:
            kind = "refund_from_verdict"

        self.events.record(
            SettlementEvent(
                kind=kind,
                handle_id=str(handle.handle_id),
                asset_id=handle.asset.asset_id,
                amount_quantity_str=f"{handle.locked_amount.quantity:f}",
                sla_id=sla.sla_id,
                principals=principals,
                outcome_receipt=receipt.to_dict(),
                metadata={"verdict_hash": verdict.verdict_hash},
            )
        )
        return receipt

    # ------------------------------------------------------------------
    # Read-back helpers for sim output
    # ------------------------------------------------------------------
    def all_events(self) -> list[SettlementEvent]:
        return self.events.load_all()


__all__ = ["Ledger"]
