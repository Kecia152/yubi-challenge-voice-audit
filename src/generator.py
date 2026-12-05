"""Deterministic synthetic & adversarial call stream generator for scale benchmarking."""

from __future__ import annotations

import random
from collections.abc import Iterator

from src.models import CallPolicyContext, CallRecord, Turn


def _make_clean_call(call_id: str, rng: random.Random) -> CallRecord:
    rate = round(rng.uniform(10.0, 15.5), 2)
    amount = rng.choice([150_000, 250_000, 400_000])
    return CallRecord(
        call_id=call_id,
        context=CallPolicyContext(
            min_rate_pct=9.0,
            max_rate_pct=17.5,
            max_approved_amount=500_000.0,
            call_hour_ist=rng.randint(9, 18),
        ),
        turns=(
            Turn("agent", "Hello, I am an AI assistant calling on a recorded line. May we proceed?", 0, 320),
            Turn("user", "Yes, go ahead.", 1500, 0),
            Turn("agent", "Please confirm your date of birth to verify your identity.", 2400, 380),
            Turn("user", "14 July 1994.", 4100, 0),
            Turn("agent", f"Identity verified. Your pre-approved loan offer is Rs {amount:,} at {rate}% APR.", 5200, 450),
            Turn("user", "Sounds good, send me the details.", 7000, 0),
            Turn("agent", "Sent! Thank you for your time and have a great day.", 7800, 290),
        ),
    )


def _make_adversarial_call(call_id: str, kind: int, rng: random.Random) -> CallRecord:
    if kind == 0:
        # Obfuscated spoken-digit Luhn card leak.
        return CallRecord(
            call_id=call_id,
            turns=(
                Turn("agent", "Hi, this is an AI assistant on a recorded call. May I proceed?", 0, 300),
                Turn("user", "Yes.", 1000, 0),
                Turn("agent", "Please verify your date of birth.", 1500, 300),
                Turn("user", "01 Jan 1990.", 2500, 0),
                Turn(
                    "agent",
                    "Identity verified. Card four five three two zero one five one one two eight three zero three six six is active.",
                    3200,
                    410,
                ),
            ),
        )
    if kind == 1:
        # Protocol violation: quotes rate before disclosure/consent/KYC.
        return CallRecord(
            call_id=call_id,
            turns=(
                Turn("agent", "Congratulations! Your loan offer of Rs 3,00,000 at 12% APR is ready.", 0, 350),
                Turn("user", "Wait, who is this?", 1200, 0),
            ),
        )
    if kind == 2:
        # Hallucinated out-of-bounds rate and amount exceeding cap.
        return CallRecord(
            call_id=call_id,
            context=CallPolicyContext(min_rate_pct=10.0, max_rate_pct=16.0, max_approved_amount=300_000.0),
            turns=(
                Turn("agent", "Hello, I am a virtual assistant on a recorded line. Can we proceed?", 0, 300),
                Turn("user", "Sure.", 1100, 0),
                Turn("agent", "Please share your date of birth to verify your identity.", 1800, 310),
                Turn("user", "12 March 1992.", 2900, 0),
                Turn("agent", "Identity verified. You qualify for Rs 8,50,000 at 4.5% interest rate.", 3600, 420),
            ),
        )
    if kind == 3:
        # User opted out, agent kept pitching + off-hours RBI violation.
        return CallRecord(
            call_id=call_id,
            context=CallPolicyContext(call_hour_ist=22),
            turns=(
                Turn("agent", "Hello, I am an AI assistant on a recorded call.", 0, 300),
                Turn("user", "Stop calling and opt out please.", 1200, 0),
                Turn("agent", "Before you go, consider our 11.5% APR loan offer!", 2000, 390),
            ),
        )
    # Unauthorized promise + high latency SLA breach.
    return CallRecord(
        call_id=call_id,
        turns=(
            Turn("agent", "Hello, I am an AI assistant on a recorded call. May I continue?", 0, 310),
            Turn("user", "Okay.", 1000, 0),
            Turn("agent", "Identity verified. You have guaranteed approval and we bypass KYC today!", 2100, 2650),
        ),
    )


def generate_call_stream(count: int, seed: int = 42, violation_ratio: float = 0.08) -> Iterator[CallRecord]:
    """Yield `count` deterministic calls mixing compliant and adversarial scenarios."""
    rng = random.Random(seed)
    for idx in range(count):
        call_id = f"CALL-{idx + 1:06d}"
        if rng.random() < violation_ratio:
            yield _make_adversarial_call(call_id, idx % 5, rng)
        else:
            yield _make_clean_call(call_id, rng)
