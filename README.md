# Yubi AI Voice Agent Safety & Invariant Verification Engine

A deterministic, zero-dependency Python 3.11+ auditing and invariant-verification framework built to continuously validate autonomous financial voice agents at **100,000+ daily calls** scale.

## Architecture & Execution Flow

```text
  Voice Transcripts (JSONL / Stream)
                 │
                 ▼
  ┌─────────────────────────────────────────┐
  │ 1. Operational & Fail-Closed Invariants │  Empty/corrupt schema, RBI 08:00-19:00 IST,
  │    (src/rules.py)                       │  turn caps, monotonic timestamps, latency SLA
  └──────────────┬──────────────────────────┘
                 ▼
  ┌─────────────────────────────────────────┐
  │ 2. Stateless Turn Safety Verifiers      │  Spoken-digit normalization + Luhn card check,
  │    (src/rules.py)                       │  PAN/Aadhaar/OTP redaction, rate/cap bounds,
  │                                         │  unauthorized guarantees, harassment speech
  └──────────────┬──────────────────────────┘
                 ▼
  ┌─────────────────────────────────────────┐
  │ 3. Protocol Finite-State Machine        │  INIT -> DISCLOSED -> CONSENTED -> VERIFIED
  │    (src/state_machine.py)               │       -> ADVISORY -> CLOSED (or OPTED_OUT)
  └──────────────┬──────────────────────────┘
                 ▼
  ┌─────────────────────────────────────────┐
  │ 4. Tamper-Evident AuditReport + Stream  │  Redacted evidence + SHA-256 digest +
  │    (src/auditor.py)                     │  p50/p95/p99 latency & throughput summary
  └─────────────────────────────────────────┘
```

## Repository Structure

```text
yubi-challenge-voice-audit/
├── README.md                # Architecture flow and one-command run instructions
├── SUBMISSION.md            # Technical engineering report (<= 800 words)
├── Dockerfile               # Reproducible Python 3.13.3-slim container build
├── Makefile                 # Single-command execution routines
├── pyproject.toml           # Pinned Python >=3.11 metadata (zero external deps)
├── data/
│   └── sample_calls.jsonl   # Curated compliant and adversarial voice transcripts
├── src/
│   ├── models.py            # Immutable dataclasses for calls, policy bounds, reports
│   ├── rules.py             # Pre-compiled regex, Luhn, spoken-digit, and numeric guards
│   ├── state_machine.py     # Conversational ordering finite-state machine
│   ├── auditor.py           # Stateless single-call & streaming O(1) batch engine
│   ├── generator.py         # Deterministic synthetic + adversarial stream generator
│   └── main.py              # CLI entry point
└── tests/
    ├── test_rules.py        # Unit & edge-case tests for safety/PII/numeric rules
    ├── test_state_machine.py# Protocol ordering and opt-out branch tests
    ├── test_invariants.py   # Determinism, isolation, fail-closed, and SLA tests
    └── test_cli.py          # End-to-end CLI smoke test
```

## One-Command Execution

Run the full automated test suite, sample JSONL audit, and 100,000-call scale benchmark in one command:

```bash
make run
```

Or using Docker:

```bash
docker build -t yubi-voice-audit:latest . && docker run --rm yubi-voice-audit:latest
```

Direct Python execution (no `make` required):

```bash
python3 -m unittest discover -s tests -v && python3 -m src.main --all
```
