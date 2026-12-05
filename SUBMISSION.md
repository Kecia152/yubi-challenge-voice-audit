**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Kecia Prashant Tamhane  
**Institution & Roll Identifier:** Vellore Institute of Technology, Bhopal | 23BCE11658  
**GitHub Repository Link:** https://github.com/Kecia152/yubi-challenge-voice-audit  
**Target Commit Hash:** `3f963c28fa5c461468dc14b8b58510f2cb552af0`

## 1. Problem Definition
Autonomous AI voice agents handling financial origination and collections at 100,000 daily calls pose severe regulatory and operational risks: leaking payment/KYC PII, quoting unapproved interest rates or loan caps, skipping mandatory recording disclosure or user consent, ignoring opt-out requests, or harassing borrowers outside permitted RBI hours. Evaluating safety with an LLM-as-a-judge is slow, non-deterministic, and expensive at 100k/day scale. This project builds a deterministic, fail-closed verification engine that audits every call transcript against strict mathematical, conversational, and operational invariants.

## 2. Solution Approach with Usecase
**User/Operator Flow:**
1. A voice platform exports completed or live call transcripts (`JSONL` or Python `CallRecord` stream) paired with per-call `CallPolicyContext` (authorized rate band, loan cap, IST call hour, latency SLA).
2. Running `make run` executes the automated test suite, audits sample transcripts, and streams 100,000 simulated calls.
3. Each call outputs a tamper-evident `AuditReport` (`PASS`/`FAIL`, final protocol state, redacted violation evidence, and SHA-256 digest), aggregated into a `BatchSummary` with `p50`/`p95`/`p99` latencies.

**Design Trade-Off & Rationale:** We chose deterministic pre-compiled rules plus a finite-state machine over ML/LLM classifiers. While an LLM might catch subtle sarcasm, deterministic verification guarantees sub-millisecond latency, zero API cost, zero hallucinations, and 100% explainability to compliance auditors.

## 3. User Interface Design
This backend auditing engine provides a clean CLI interface (`src/main.py`) printing per-call `PASS`/`FAIL` status, redacted evidence (`************0366` instead of raw card numbers), turn indices, SHA-256 report hashes, and a structured 100k-call benchmark summary table.

## 4. System Architecture & Technical Approach
**Domain Formulation:** Each call `C = (T_0, ..., T_{n-1}, P)` has ordered turns `T_i` and dynamic policy bounds `P`. Verification evaluates three predicate sets:
- **Turn Safety & Redaction (`src/rules.py`):** Pre-compiled regexes run after spoken-digit normalization (`"four five three two..." -> "4532..."`). Card candidates must satisfy the Luhn checksum (`sum(d'_i) % 10 == 0`) to eliminate false positives on 16-digit reference IDs. Quoted percentages and amounts (handling `lakh`/`crore` multipliers) are checked against `[min_rate_pct, max_rate_pct]` and `max_approved_amount`.
- **Protocol Finite-State Machine (`src/state_machine.py`):** Models compliant call ordering `INIT -> DISCLOSED -> CONSENTED -> VERIFIED -> ADVISORY -> CLOSED` (with `OPTED_OUT` terminal branch). Financial advisory turns before disclosure, consent, or two-step KYC verification emit critical violations.
- **Stateless Streaming Auditor (`src/auditor.py`):** Uses Python `dataclasses(frozen=True)` and generator streaming so memory stays `O(1)` in corpus size, computing a deterministic SHA-256 digest excluding wall-clock timing.

## 5. Invariants, Concurrency & Edge Conditions
- **Determinism & Isolation:** `audit_call` holds zero mutable global state; auditing a poisoned call never affects subsequent calls (`test_zero_cross_call_state_leakage`).
- **Fail-Closed:** Empty transcripts, malformed JSONL lines, invalid speakers, or non-monotonic timestamps (`t_i < t_{i-1}`) immediately emit `CRITICAL`/`HIGH` violations instead of crashing or passing.
- **Adversarial Edge Cases Tested:** Spoken-digit PII obfuscation, masked last-4 digits (`ending in 0366` allowed), 16-digit non-Luhn IDs vs. 12-digit Aadhaar boundary slicing, user-spoken PII (not blamed on agent), same-turn KYC ask + loan pitch, and RBI window boundaries (`07:00`, `08:00`, `18:00`, `19:00` IST).

## 6. Empirical Benchmarks & Performance Metrics
Measured on Apple Silicon (macOS, Python 3.13.3, single-threaded, `seed=42`, `tracemalloc` enabled):
- **Dataset:** 100,000 streamed calls (91,824 compliant, 8,176 adversarial/non-compliant).
- **Throughput:** `4,900 calls/sec` (`20.408 s` total — 4,224x faster than the 1.16 calls/sec average of 100k daily calls).
- **Per-Call Latency:** `p50 = 159.0 us`, `p95 = 182.6 us`, `p99 = 216.8 us`.
- **Peak Traced Memory:** `3,136.7 KB` (~3.1 MB).
- **Automated Tests:** 18/18 unit, protocol, and invariant tests pass in `1.076 s`.

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-Off:** Pure Python 3.11+ with zero external packages maximizes reproducibility and auditability at the cost of single-core GIL execution.
- **10x Scale Bottleneck (1M+ calls/day or live bursts):** Python regex scanning and `tracemalloc` allocation overhead saturate a single CPU core around ~5k calls/sec. **Remediation:** Shard call streams across `multiprocessing` workers (stateless design requires zero inter-worker locks) or port the hot regex/Luhn path to Rust (`PyO3`) while retaining the identical state-machine contract.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Antigravity AI engineering assistant (Gemini) for scaffolding, test generation, and code review.
- **Bug Caught & Fixed:** During initial invariant testing, the Aadhaar regex `(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)` falsely flagged a non-Luhn 16-digit reference ID (`4532-0151-1283-0367`) because `(?!\d)` stopped at the hyphen `-0367` and sliced the first 12 digits. **Diagnosis & Fix:** Added fixed-width negative lookbehinds `(?<!\d)(?<!\d )(?<!\d-)` and lookahead `(?![ -]?\d)` plus card-span exclusion in `src/rules.py`, verified by `test_luhn_distinguishes_valid_card_from_random_16_digit_id`.
