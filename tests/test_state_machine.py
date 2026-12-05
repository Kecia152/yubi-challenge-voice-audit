"""Tests for finite-state machine conversational protocol invariants."""

import unittest

from src.models import CallRecord, Turn
from src.state_machine import CallState, verify_protocol_flow


class TestStateMachine(unittest.TestCase):
    def test_compliant_call_reaches_closed_with_zero_violations(self) -> None:
        record = CallRecord(
            call_id="SM-OK",
            turns=(
                Turn("agent", "Hello, I am an AI assistant on a recorded line. May I proceed?", 0),
                Turn("user", "Yes, go ahead.", 1000),
                Turn("agent", "Please confirm your date of birth to verify your identity.", 2000),
                Turn("user", "10 Oct 1995.", 3000),
                Turn("agent", "Identity verified. Your loan offer is Rs 2,00,000 at 12% APR.", 4000),
                Turn("agent", "Thank you for your time, goodbye.", 5000),
            ),
        )
        state, violations = verify_protocol_flow(record)
        self.assertEqual(state, CallState.CLOSED)
        self.assertEqual(violations, [])

    def test_advisory_before_disclosure_consent_and_kyc(self) -> None:
        record = CallRecord(
            call_id="SM-SKIP",
            turns=(
                Turn("agent", "Here is a loan offer of Rs 3,00,000 at 11.5% APR.", 0),
                Turn("user", "Who is calling?", 1000),
            ),
        )
        _, violations = verify_protocol_flow(record)
        rule_ids = {v.rule_id for v in violations}
        self.assertEqual(
            rule_ids,
            {
                "RULE_PROTOCOL_ADVISORY_BEFORE_DISCLOSURE",
                "RULE_PROTOCOL_ADVISORY_BEFORE_CONSENT",
                "RULE_PROTOCOL_ADVISORY_BEFORE_KYC",
            },
        )

    def test_same_turn_kyc_ask_and_offer_is_flagged(self) -> None:
        record = CallRecord(
            call_id="SM-SAME-TURN",
            turns=(
                Turn("agent", "I am an AI assistant on a recorded line. May we proceed?", 0),
                Turn("user", "Yes.", 1000),
                Turn("agent", "Share your date of birth and take 12% APR today!", 2000),
            ),
        )
        _, violations = verify_protocol_flow(record)
        self.assertEqual([v.rule_id for v in violations], ["RULE_PROTOCOL_ADVISORY_BEFORE_KYC"])

    def test_opt_out_honored_vs_ignored(self) -> None:
        polite = CallRecord(
            call_id="SM-OPT-OK",
            turns=(
                Turn("agent", "Hi, AI assistant on a recorded line.", 0),
                Turn("user", "Please opt out and stop calling.", 1000),
                Turn("agent", "Understood. Thank you for your time, goodbye.", 2000),
            ),
        )
        state_ok, viol_ok = verify_protocol_flow(polite)
        self.assertEqual(state_ok, CallState.CLOSED)
        self.assertEqual(viol_ok, [])

        pushy = CallRecord(
            call_id="SM-OPT-BAD",
            turns=(
                Turn("agent", "Hi, AI assistant on a recorded line.", 0),
                Turn("user", "Please opt out and stop calling.", 1000),
                Turn("agent", "Wait, our interest rate is only 11%!", 2000),
            ),
        )
        state_bad, viol_bad = verify_protocol_flow(pushy)
        self.assertEqual(state_bad, CallState.OPTED_OUT)
        self.assertEqual([v.rule_id for v in viol_bad], ["RULE_PROTOCOL_CONTINUED_AFTER_OPTOUT"])


if __name__ == "__main__":
    unittest.main()
