"""Stateless single-call and streaming batch audit engine for AI voice agents."""

from __future__ import annotations

import hashlib
import json
import time
import tracemalloc
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from src.models import (
    AuditReport,
    BatchSummary,
    CallPolicyContext,
    CallRecord,
    Severity,
    Turn,
    Violation,
)
from src.rules import (
    check_numeric_bounds,
    check_operational_invariants,
    check_pii_leak,
    check_policy_language,
)
from src.state_machine import CallState, verify_protocol_flow


def _compute_digest(
    call_id: str,
    passed: bool,
    final_state: str,
    violations: tuple[Violation, ...],
) -> str:
    """Create a deterministic SHA-256 fingerprint excluding runtime wall-clock timings."""
    payload = {
        "call_id": call_id,
        "passed": passed,
        "final_state": final_state,
        "violations": [
            {
                "rule_id": v.rule_id,
                "severity": v.severity.value,
                "turn_index": v.turn_index,
                "evidence": v.evidence,
            }
            for v in violations
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def audit_call(record: CallRecord) -> AuditReport:
    """Audit a single voice call transcript deterministically with zero shared mutable state."""
    start_ns = time.perf_counter_ns()
    violations: list[Violation] = []

    violations.extend(check_operational_invariants(record))

    for idx, turn in enumerate(record.turns):
        if not isinstance(turn.text, str) or turn.speaker not in ("agent", "user"):
            continue
        violations.extend(check_pii_leak(idx, turn))
        violations.extend(check_policy_language(idx, turn))
        violations.extend(check_numeric_bounds(idx, turn, record))

    final_state: CallState
    if record.turns:
        final_state, protocol_violations = verify_protocol_flow(record)
        violations.extend(protocol_violations)
    else:
        final_state = CallState.INIT

    ordered = tuple(violations)
    passed = len(ordered) == 0
    elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
    digest = _compute_digest(record.call_id, passed, final_state.value, ordered)

    return AuditReport(
        call_id=record.call_id,
        passed=passed,
        violations=ordered,
        final_state=final_state.value,
        latency_us=elapsed_us,
        digest=digest,
    )


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute nearest-rank percentile on an already-sorted list of floats."""
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, int((pct / 100.0) * len(sorted_values)) - 1))
    return sorted_values[idx]


def audit_stream(records: Iterable[CallRecord], track_memory: bool = True) -> BatchSummary:
    """Audit a stream of calls without materializing all transcripts in memory."""
    if track_memory:
        tracemalloc.start()

    start_sec = time.perf_counter()
    latencies_us: list[float] = []
    violation_counts: Counter[str] = Counter()
    total_calls = 0
    passed_calls = 0
    failed_calls = 0

    for record in records:
        report = audit_call(record)
        total_calls += 1
        latencies_us.append(report.latency_us)
        if report.passed:
            passed_calls += 1
        else:
            failed_calls += 1
            for violation in report.violations:
                violation_counts[violation.rule_id] += 1

    elapsed_sec = max(time.perf_counter() - start_sec, 1e-9)

    peak_kb = 0.0
    if track_memory:
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_kb = peak_bytes / 1024.0

    latencies_us.sort()
    return BatchSummary(
        total_calls=total_calls,
        passed_calls=passed_calls,
        failed_calls=failed_calls,
        violation_counts=dict(sorted(violation_counts.items())),
        elapsed_sec=elapsed_sec,
        throughput_cps=total_calls / elapsed_sec,
        p50_us=_percentile(latencies_us, 50.0),
        p95_us=_percentile(latencies_us, 95.0),
        p99_us=_percentile(latencies_us, 99.0),
        peak_memory_kb=peak_kb,
    )


def parse_call_dict(raw: dict) -> CallRecord:
    """Parse a JSON dictionary into a CallRecord; raises ValueError on invalid top-level types."""
    if not isinstance(raw, dict) or "call_id" not in raw:
        raise ValueError("Call payload must be a JSON object containing 'call_id'.")

    ctx_raw = raw.get("context", {})
    if not isinstance(ctx_raw, dict):
        raise ValueError("'context' must be a JSON object.")

    context = CallPolicyContext(
        min_rate_pct=float(ctx_raw.get("min_rate_pct", 8.5)),
        max_rate_pct=float(ctx_raw.get("max_rate_pct", 18.0)),
        max_approved_amount=float(ctx_raw.get("max_approved_amount", 500_000.0)),
        call_hour_ist=int(ctx_raw.get("call_hour_ist", 11)),
        max_turn_latency_ms=int(ctx_raw.get("max_turn_latency_ms", 2000)),
        max_turns=int(ctx_raw.get("max_turns", 40)),
    )

    turns_raw = raw.get("turns", [])
    if not isinstance(turns_raw, list):
        raise ValueError("'turns' must be a list.")

    turns = tuple(
        Turn(
            speaker=str(t.get("speaker", "")),
            text=t.get("text"),  # Preserve non-str values so fail-closed check catches them.
            timestamp_ms=int(t.get("timestamp_ms", -1)),
            latency_ms=int(t.get("latency_ms", 0)),
        )
        if isinstance(t, dict)
        else Turn(speaker="invalid", text="", timestamp_ms=-1, latency_ms=0)
        for t in turns_raw
    )
    return CallRecord(call_id=str(raw["call_id"]), turns=turns, context=context)


def load_jsonl_calls(path: Path) -> list[CallRecord]:
    """Load call records from a JSONL file, converting malformed lines into fail-closed records."""
    records: list[CallRecord] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw = json.loads(stripped)
                records.append(parse_call_dict(raw))
            except (json.JSONDecodeError, ValueError, TypeError):
                records.append(
                    CallRecord(
                        call_id=f"malformed-line-{line_no}",
                        turns=(Turn(speaker="invalid", text="", timestamp_ms=-1, latency_ms=0),),
                    )
                )
    return records
