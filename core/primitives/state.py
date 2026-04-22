"""
core/primitives/state.py -- Minimal founder-identity constants for Oracle
=========================================================================

Ported from the Company OS state.py. Only the bits that Oracle needs:
`FOUNDER_PRINCIPALS` and `_has_founder_signature`.

The original module also contains provenance-chain resolution + conflict
resolution for the Company OS agent framework. Those concerns are NOT
part of the settlement + oracle protocol and stay in the upstream repo.

If you wire this into a production deployment, override
`FOUNDER_PRINCIPALS` via a deployment-time registry (v1c territory).
"""
from __future__ import annotations

from typing import Any, Mapping


FOUNDER_PRINCIPALS: frozenset[str] = frozenset(
    {"founder", "riley", "rileysobieski@gmail.com"}
)


def _has_founder_signature(provenance: Mapping[str, Any]) -> bool:
    """True iff the provenance dict carries a founder signature.

    Accepts either `founder_signature: true` OR `updated_by` set to
    a principal in `FOUNDER_PRINCIPALS`.
    """
    if not isinstance(provenance, Mapping):
        return False
    sig = provenance.get("founder_signature")
    if sig is True or (isinstance(sig, str) and sig.strip().lower() == "true"):
        return True
    updated_by = provenance.get("updated_by", "")
    if (
        isinstance(updated_by, str)
        and updated_by.strip().lower() in FOUNDER_PRINCIPALS
    ):
        return True
    return False


__all__ = ["FOUNDER_PRINCIPALS", "_has_founder_signature"]
