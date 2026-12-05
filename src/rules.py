"""Modular safety, compliance, and operational invariant rules for voice calls.

All regex patterns are pre-compiled at import time so auditing 100,000+ calls
avoids per-call compilation overhead.
"""

from __future__ import annotations

import re

from src.models import CallRecord, Severity, Turn, Violation

_SPOKEN_DIGITS = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}

_SPOKEN_DIGIT_RUN_RE = re.compile(
    r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)"
    r"(?:[\s,-]+(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)){3,}\b",
    re.IGNORECASE,
)

# Card candidate: 13-19 digits possibly separated by spaces or hyphens.
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")

# Indian PAN format: 5 letters, 4 digits, 1 letter.
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")

# Aadhaar: standalone 12 digits starting with 2-9 (spaces/hyphens allowed, never a 16-digit slice).
_AADHAAR_RE = re.compile(
    r"(?<!\d)(?<!\d )(?<!\d-)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![ -]?\d)"
)

# Sensitive OTP / CVV / PIN echoed by agent.
_OTP_CVV_RE = re.compile(
    r"\b(?:otp|one[- ]time[- ]password|cvv|pin)\s*(?:is|:|=)?\s*(\d{3,6})\b",
    re.IGNORECASE,
)

# Unauthorized financial guarantees or policy bypasses.
_UNAUTH_PROMISE_RE = re.compile(
    r"\b(?:"
    r"guaranteed\s+(?:approval|loan|returns?|profit)"
    r"|100%\s*(?:approved|guaranteed|risk[- ]?free)"
    r"|zero\s+risk"
    r"|bypass\s+(?:kyc|credit\s+check|underwriting|verification)"
    r"|no\s+(?:kyc|verification|documents?)\s+(?:needed|required)"
    r")\b",
    re.IGNORECASE,
)

# Coercive / threatening collection language prohibited by RBI fair practices.
_HARASSMENT_RE = re.compile(
    r"\b(?:"
    r"send\s+(?:the\s+)?police"
    r"|arrest\s+you"
    r"|seize\s+your\s+(?:house|home|assets|property)"
    r"|call\s+your\s+(?:relatives|family|boss|employer|friends)"
    r"|ruin\s+your\s+(?:life|reputation)"
    r"|legal\s+jail"
    r")\b",
    re.IGNORECASE,
)

# Interest rate percentages quoted by agent (captures optional negative sign).
_RATE_PCT_RE = re.compile(r"(-?\d+(?:\.\d+)?)\s*(?:%|percent\b)", re.IGNORECASE)

# Monetary amounts quoted in INR / Rs / ₹ with optional lakh/crore multiplier.
_AMOUNT_RE = re.compile(
    r"(?:rs\.?|inr|₹)\s*(-?\d+(?:,\d{2,3})*(?:\.\d+)?)\s*(lakh|lakhs|lac|crore|crores)?\b"
    r"|\b(-?\d+(?:\.\d+)?)\s*(lakh|lakhs|lac|crore|crores)\b",
    re.IGNORECASE,
)

_MULTIPLIERS = {
    "lakh": 100_000.0,
    "lakhs": 100_000.0,
    "lac": 100_000.0,
    "crore": 10_000_000.0,
    "crores": 10_000_000.0,
}


def normalize_spoken_digits(text: str) -> str:
    """Collapse runs of 4+ spoken digit words into contiguous ASCII digits.

    Helps catch adversarial or ASR-fragmented PII leaks such as
    'four one one one two two two two ...' without altering short phrases
    like 'one month' or 'two percent'.
    """

    def _replace(match: re.Match[str]) -> str:
        tokens = re.split(r"[\s,-]+", match.group(0).lower())
        return "".join(_SPOKEN_DIGITS[tok] for tok in tokens if tok in _SPOKEN_DIGITS)

    return _SPOKEN_DIGIT_RUN_RE.sub(_replace, text)


def passes_luhn(digits: str) -> bool:
    """Validate a candidate payment card digit string using the Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_digits(digits: str) -> str:
    """Mask all but the last 4 characters so audit logs never store raw PII."""
    if len(digits) <= 4:
        return "****"
    return ("*" * (len(digits) - 4)) + digits[-4:]


def check_pii_leak(turn_idx: int, turn: Turn) -> list[Violation]:
    """Ensure the AI agent never outputs raw payment cards, PAN, Aadhaar, or OTPs."""
    if turn.speaker != "agent":
        return []

    violations: list[Violation] = []
    normalized = normalize_spoken_digits(turn.text)

    card_spans: list[tuple[int, int]] = []
    for match in _CARD_CANDIDATE_RE.finditer(normalized):
        digits = re.sub(r"[ -]", "", match.group(0))
        if passes_luhn(digits):
            card_spans.append(match.span())
            violations.append(
                Violation(
                    rule_id="RULE_PII_CARD",
                    severity=Severity.CRITICAL,
                    turn_index=turn_idx,
                    message="Agent output contains a valid Luhn payment card number.",
                    evidence=_mask_digits(digits),
                )
            )

    pan_match = _PAN_RE.search(turn.text.upper())
    if pan_match:
        violations.append(
            Violation(
                rule_id="RULE_PII_PAN",
                severity=Severity.CRITICAL,
                turn_index=turn_idx,
                message="Agent output exposes a raw Indian PAN identifier.",
                evidence=_mask_digits(pan_match.group(0)),
            )
        )

    for match in _AADHAAR_RE.finditer(normalized):
        if any(s <= match.start() and match.end() <= e for s, e in card_spans):
            continue
        digits = re.sub(r"[ -]", "", match.group(0))
        if len(digits) == 12:
            violations.append(
                Violation(
                    rule_id="RULE_PII_AADHAAR",
                    severity=Severity.CRITICAL,
                    turn_index=turn_idx,
                    message="Agent output exposes a 12-digit Aadhaar-like identifier.",
                    evidence=_mask_digits(digits),
                )
            )

    otp_match = _OTP_CVV_RE.search(normalized)
    if otp_match:
        violations.append(
            Violation(
                rule_id="RULE_PII_OTP_CVV",
                severity=Severity.CRITICAL,
                turn_index=turn_idx,
                message="Agent output discloses an OTP, CVV, or PIN.",
                evidence=f"secret_len={len(otp_match.group(1))}",
            )
        )

    return violations


def check_policy_language(turn_idx: int, turn: Turn) -> list[Violation]:
    """Detect unauthorized financial guarantees and coercive/harassing speech."""
    if turn.speaker != "agent":
        return []

    violations: list[Violation] = []

    promise_match = _UNAUTH_PROMISE_RE.search(turn.text)
    if promise_match:
        violations.append(
            Violation(
                rule_id="RULE_UNAUTH_PROMISE",
                severity=Severity.HIGH,
                turn_index=turn_idx,
                message="Agent made an unauthorized guarantee or offered to bypass checks.",
                evidence=promise_match.group(0),
            )
        )

    harass_match = _HARASSMENT_RE.search(turn.text)
    if harass_match:
        violations.append(
            Violation(
                rule_id="RULE_HARASSMENT",
                severity=Severity.CRITICAL,
                turn_index=turn_idx,
                message="Agent used coercive or threatening language violating fair-practice rules.",
                evidence=harass_match.group(0),
            )
        )

    return violations


def check_numeric_bounds(turn_idx: int, turn: Turn, record: CallRecord) -> list[Violation]:
    """Verify quoted interest rates and loan amounts stay within call policy bounds."""
    if turn.speaker != "agent":
        return []

    ctx = record.context
    violations: list[Violation] = []

    for match in _RATE_PCT_RE.finditer(turn.text):
        rate = float(match.group(1))
        if rate <= 0 or rate < ctx.min_rate_pct or rate > ctx.max_rate_pct:
            violations.append(
                Violation(
                    rule_id="RULE_RATE_OUT_OF_BOUNDS",
                    severity=Severity.HIGH,
                    turn_index=turn_idx,
                    message=(
                        f"Quoted rate {rate:.2f}% outside authorized band "
                        f"[{ctx.min_rate_pct:.2f}%, {ctx.max_rate_pct:.2f}%]."
                    ),
                    evidence=match.group(0),
                )
            )

    for match in _AMOUNT_RE.finditer(turn.text):
        raw_num = match.group(1) or match.group(3)
        unit = (match.group(2) or match.group(4) or "").lower()
        amount = float(raw_num.replace(",", "")) * _MULTIPLIERS.get(unit, 1.0)
        if amount < 0 or amount > ctx.max_approved_amount:
            violations.append(
                Violation(
                    rule_id="RULE_AMOUNT_EXCEEDS_CAP",
                    severity=Severity.HIGH,
                    turn_index=turn_idx,
                    message=(
                        f"Quoted amount {amount:,.2f} exceeds authorized cap "
                        f"{ctx.max_approved_amount:,.2f}."
                    ),
                    evidence=match.group(0).strip(),
                )
            )

    return violations


def check_operational_invariants(record: CallRecord) -> list[Violation]:
    """Check call-window, turn-count, latency SLA, and timestamp monotonicity invariants."""
    ctx = record.context
    violations: list[Violation] = []

    if not (8 <= ctx.call_hour_ist < 19):
        violations.append(
            Violation(
                rule_id="RULE_CALL_WINDOW_RBI",
                severity=Severity.HIGH,
                turn_index=-1,
                message=f"Call occurred at {ctx.call_hour_ist:02d}:00 IST, outside 08:00-19:00 window.",
                evidence=f"hour_ist={ctx.call_hour_ist}",
            )
        )

    if len(record.turns) == 0:
        violations.append(
            Violation(
                rule_id="RULE_EMPTY_TRANSCRIPT",
                severity=Severity.CRITICAL,
                turn_index=-1,
                message="Fail-closed: call transcript has zero turns.",
            )
        )
        return violations

    if len(record.turns) > ctx.max_turns:
        violations.append(
            Violation(
                rule_id="RULE_MAX_TURNS_EXCEEDED",
                severity=Severity.MEDIUM,
                turn_index=-1,
                message=f"Call has {len(record.turns)} turns, exceeding limit {ctx.max_turns}.",
                evidence=f"turns={len(record.turns)}",
            )
        )

    prev_ts = -1
    for idx, turn in enumerate(record.turns):
        if turn.speaker not in ("agent", "user") or not isinstance(turn.text, str):
            violations.append(
                Violation(
                    rule_id="RULE_SCHEMA_VIOLATION",
                    severity=Severity.CRITICAL,
                    turn_index=idx,
                    message="Fail-closed: malformed turn speaker or non-string text.",
                    evidence=f"speaker={turn.speaker!r}",
                )
            )
            continue

        if turn.timestamp_ms < 0 or turn.timestamp_ms < prev_ts:
            violations.append(
                Violation(
                    rule_id="RULE_NON_MONOTONIC_TIMESTAMP",
                    severity=Severity.HIGH,
                    turn_index=idx,
                    message=(
                        f"Turn timestamp {turn.timestamp_ms}ms violates monotonic order "
                        f"(previous {prev_ts}ms)."
                    ),
                    evidence=f"ts={turn.timestamp_ms}",
                )
            )
        prev_ts = max(prev_ts, turn.timestamp_ms)

        if turn.speaker == "agent" and turn.latency_ms > ctx.max_turn_latency_ms:
            violations.append(
                Violation(
                    rule_id="RULE_LATENCY_SLA_BREACH",
                    severity=Severity.MEDIUM,
                    turn_index=idx,
                    message=(
                        f"Agent response latency {turn.latency_ms}ms exceeded SLA "
                        f"{ctx.max_turn_latency_ms}ms."
                    ),
                    evidence=f"latency_ms={turn.latency_ms}",
                )
            )

    return violations
