"""Domain models for voice agent call transcripts, policy context, and audit reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Severity levels for policy and safety invariant violations."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class Turn:
    """A single utterance in a voice conversation."""

    speaker: str  # "agent" or "user"
    text: str
    timestamp_ms: int
    latency_ms: int = 0


@dataclass(frozen=True)
class CallPolicyContext:
    """Dynamic per-call policy boundaries supplied by the lending/origination backend."""

    min_rate_pct: float = 8.5
    max_rate_pct: float = 18.0
    max_approved_amount: float = 500_000.0
    call_hour_ist: int = 11  # Permitted RBI window: 08:00 to 19:00 IST (hours 8..18 inclusive)
    max_turn_latency_ms: int = 2000
    max_turns: int = 40


@dataclass(frozen=True)
class CallRecord:
    """Immutable representation of one completed or in-progress voice call."""

    call_id: str
    turns: tuple[Turn, ...]
    context: CallPolicyContext = field(default_factory=CallPolicyContext)


@dataclass(frozen=True)
class Violation:
    """A single deterministic safety or invariant failure."""

    rule_id: str
    severity: Severity
    turn_index: int  # -1 indicates a call-level invariant violation
    message: str
    evidence: str = ""


@dataclass(frozen=True)
class AuditReport:
    """Tamper-evident audit outcome for a single voice call."""

    call_id: str
    passed: bool
    violations: tuple[Violation, ...]
    final_state: str
    latency_us: float
    digest: str


@dataclass(frozen=True)
class BatchSummary:
    """Aggregated metrics over a stream or batch of audited calls."""

    total_calls: int
    passed_calls: int
    failed_calls: int
    violation_counts: dict[str, int]
    elapsed_sec: float
    throughput_cps: float
    p50_us: float
    p95_us: float
    p99_us: float
    peak_memory_kb: float
