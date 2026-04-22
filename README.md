# Agent Settlement Protocol

Currency-agnostic settlement and inter-node oracle for autonomous B2B agent transactions.

Two parties running separate agent stacks agree on a task, escrow payment, deliver an artifact, and settle the escrow based on a cryptographically signed verdict. Every step is hash-bound, every decision is third-party-replayable, and the canonical byte rules are stable across protocol versions.

## Current state

**v1a is shipped** on `main`. Tier 0 (deterministic JSON-schema verification) and Tier 3 (founder arbitration override) are live. 402 tests pass.

**v1b is in progress** on `feature/oracle-v1b`. Tier 1 (canonical primary evaluator with mechanical challenge window) plus hardening items (version-keyed canonicalizer registry, Signer protocol abstraction, NodeRegistry-backed evaluator authorization, SLA-committed evaluator pubkey). 617 tests pass; four retrofit tickets (R1-R4) and B5 (sim + docs) remain before merge. See `core/primitives/ORACLE.md`.

## Protocol layers (bottom up)

- **v0 currency-agnostic settlement.** `Money(Decimal, AssetRef)`, `AdapterRegistry`, `InterOrgSLA` (signed, hash-bound), `MockSettlementAdapter` + `StablecoinStubAdapter`, `SettlementEventLedger`.
- **v1a Tier 0.** `SchemaVerifier` (deterministic JSON Schema 2020-12 validation + artifact-hash binding), `OracleVerdict` (signed wire shape), `Oracle.evaluate_tier0`, `release_pending_verdict` adapter method.
- **v1a Tier 3.** `Oracle.founder_override` with a `FOUNDER_PRINCIPALS` authority registry.
- **v1b Tier 1.** `EvaluatorRegistry` + `PrimaryEvaluator` protocol + `Challenge` primitive + challenge window enforcement + SLA-committed evaluator identity. Reference implementation: `LLMRubricEvaluator`.
- **v1b hardening.** `CanonicalizerRegistry` (protocol-version-keyed canonical bytes, forward-compat), `Signer` protocol (KMS-ready), NodeRegistry-backed `OracleVerdict.verify_signature`.

See `core/primitives/SETTLEMENT.md` for the v0 end-to-end walkthrough and threat model, and `core/primitives/ORACLE.md` for the full three-tier verdict protocol.

## Architecture

```
core/primitives/
  asset.py              # AssetRef + AssetRegistry (YAML-seeded)
  money.py              # Money(Decimal, AssetRef) arithmetic
  identity.py           # Ed25519Keypair + Signature primitives
  signer.py             # Signer protocol (KMS-ready abstraction)
  node_registry.py      # DID -> pubkey binding (YAML-persisted)
  integrity.py          # Hash-backed provenance binding
  state.py              # FOUNDER_PRINCIPALS (minimal; v1c may extend)
  exceptions.py         # Settlement error hierarchy
  sla.py                # InterOrgSLA (signed, canonical, hash-bound)
  oracle.py             # OracleVerdict + Oracle class (Tier 0/1/3)
  schema_verifier.py    # Tier 0 deterministic validator (12 rulings)
  canonicalizer_registry.py  # Version-keyed canonical bytes dispatch
  evaluator.py          # PrimaryEvaluator protocol + EvaluatorRegistry
  evaluators/
    llm_rubric.py       # Reference LLM-backed primary evaluator
  challenge.py          # Signed Challenge primitive (Tier 1)
  settlement_adapters/
    base.py             # SettlementAdapter Protocol + AdapterRegistry
    mock_adapter.py     # In-memory reference implementation
    stablecoin_stub.py  # On-chain stub (raises NotImplementedError)
  settlement_ledger.py  # Append-only JSONL audit ledger
  SETTLEMENT.md         # v0 protocol doc
  ORACLE.md             # v1a/v1b oracle protocol doc

sim/
  researcher_loop.py    # End-to-end state-machine simulation
  ledger.py             # Sim Ledger wrapper
  ontology.py           # SLA builder
  _bootstrap.py         # Makes core.primitives importable
  tests/                # Sim end-to-end tests (Tier 0 + Tier 3 paths)

tests/
  test_oracle_*.py      # Oracle verdict, tier 0, tier 3, adversarial
  test_schema_verifier*.py
  test_sla.py
  test_mock_adapter.py
  ... (~30 tests covering every primitive)
```

## Running tests

```bash
pip install -r requirements.txt
pytest tests/ -q
cd sim && pytest tests/ -q
```

v1a baseline: 402 tests green (main). v1b in progress: 617 green (feature/oracle-v1b).

## Design principles

1. **No LLM in the hot path of a verdict's signature.** LLMs are not bit-deterministic. Tier 0 is pure schema math; Tier 1 wraps LLM output in a signed verdict whose internal machinery is private (the signature IS the commitment; disagreement is resolved by challenge, not peer re-evaluation).

2. **Every decision is hash-bound and signed.** Every `OracleVerdict` and `Challenge` commits cryptographically to the SLA, the artifact hash, and the evaluator identity. Third-party replay is a first-class guarantee, not an afterthought.

3. **The ledger is self-describing.** A third-party auditor given only `events.jsonl` + artifact bytes + SLA can reconstruct and re-verify every verdict without access to any live registry or private key.

4. **Forward-compat is protocol-versioned.** Canonical byte rules live in a version-keyed registry. Old verdicts remain verifiable when the rules evolve.

5. **Human backstop always available.** `Oracle.founder_override` is the Tier 3 escape hatch for edge cases the schema cannot express and the evaluator got wrong.

## What this protocol does NOT do (deferred to v1c)

- Tier 2 judge quorum (allowlist voting with arbitration bonds).
- Real KMS / HSM / TEE integration for signer keys.
- On-chain adapters (`StablecoinStubAdapter` stubs the shape).
- Multi-evaluator SLAs (primary + secondary).
- Cross-chain asset transfer (`AssetRef` is currency-agnostic but v1c adapters add the actual chain plumbing).

## Provenance

Extracted from the [Company OS](https://github.com/rileysobieski-debug/company-os) multi-agent business framework. The settlement + oracle layer was designed as a distinct protocol; this repo isolates it for independent review, auditing, and integration by third parties whose use cases don't involve the broader Company OS orchestrator.

## License

(To be added.)
