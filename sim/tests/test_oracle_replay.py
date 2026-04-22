"""Replay test: load events.jsonl from disk after sim completion and
re-verify every verdict_issued entry's signature from scratch.

This test acts as an independent third-party verifier -- it loads the
JSONL, reconstructs OracleVerdict objects from the metadata dict in each
verdict_issued event, and calls verify_signature() on each. Zero failures
is the acceptance criterion.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import _bootstrap  # noqa: F401

from core.primitives.oracle import OracleVerdict

from researcher_loop import SettlementState, run_sim


def test_replay_signatures_from_disk(tmp_path):
    """Run the sim end-to-end, then reload events.jsonl and verify every
    verdict_issued signature independently."""
    ledger_dir = tmp_path / "replay-run"
    ctx = run_sim(
        "replay-signature-test task",
        ledger_dir=ledger_dir,
    )
    assert ctx.state == SettlementState.COMPLETE

    events_dir = ctx.ledger.events.ledger_dir
    jsonl_path = events_dir / "events.jsonl"
    assert jsonl_path.exists(), f"events.jsonl not found at {jsonl_path}"

    lines = [ln for ln in jsonl_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert lines, "events.jsonl is empty"

    verdict_events = [
        json.loads(ln)
        for ln in lines
        if json.loads(ln).get("kind") == "verdict_issued"
    ]
    assert verdict_events, "no verdict_issued events found in ledger"

    failures: list[str] = []
    for ev in verdict_events:
        verdict_dict = ev.get("metadata", {}).get("verdict")
        if verdict_dict is None:
            failures.append(
                f"verdict_issued event missing metadata.verdict: {ev}"
            )
            continue
        try:
            verdict = OracleVerdict.from_dict(verdict_dict)
            verdict.verify_signature()
        except Exception as exc:
            failures.append(
                f"verdict {verdict_dict.get('verdict_hash', '?')[:16]} failed: {exc}"
            )

    assert not failures, (
        f"{len(failures)} verdict(s) failed replay verification:\n"
        + "\n".join(failures)
    )


def test_replay_multiple_runs(tmp_path):
    """Run the sim twice (different ledger dirs) and replay both sets of
    verdict_issued events. Confirms the replay harness handles two
    independent ledgers."""
    failures: list[str] = []

    for i in range(2):
        ledger_dir = tmp_path / f"run-{i}"
        ctx = run_sim(
            f"multi-replay test run {i}",
            ledger_dir=ledger_dir,
        )
        assert ctx.state == SettlementState.COMPLETE

        events_dir = ctx.ledger.events.ledger_dir
        jsonl_path = events_dir / "events.jsonl"
        lines = [
            ln for ln in jsonl_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]

        for ln in lines:
            ev = json.loads(ln)
            if ev.get("kind") != "verdict_issued":
                continue
            verdict_dict = ev.get("metadata", {}).get("verdict")
            if verdict_dict is None:
                failures.append(f"run {i}: missing metadata.verdict in event")
                continue
            try:
                verdict = OracleVerdict.from_dict(verdict_dict)
                verdict.verify_signature()
            except Exception as exc:
                failures.append(
                    f"run {i}: verdict {verdict_dict.get('verdict_hash', '?')[:16]} "
                    f"failed: {exc}"
                )

    assert not failures, (
        f"{len(failures)} verdict(s) failed replay:\n" + "\n".join(failures)
    )
