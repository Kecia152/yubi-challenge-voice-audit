"""Unit and edge-case tests for safety, PII, numeric, and operational rules."""

import unittest

from src.models import CallPolicyContext, CallRecord, Turn
from src.rules import (
    check_numeric_bounds,
    check_operational_invariants,
    check_pii_leak,
    check_policy_language,
    passes_luhn,
)


class TestRules(unittest.TestCase):
    def test_luhn_distinguishes_valid_card_from_random_16_digit_id(self) -> None:
        self.assertTrue(passes_luhn("4532015112830366"))
        self.assertFalse(passes_luhn("4532015112830367"))

        non_card_turn = Turn("agent", "Your reference number is 4532-0151-1283-0367.", 100)
        self.assertEqual(check_pii_leak(0, non_card_turn), [])

    def test_spoken_digit_obfuscation_caught_and_redacted(self) -> None:
        obfuscated = Turn(
            "agent",
            "Confirming card four five three two zero one five one one two eight three zero three six six.",
            100,
        )
        violations = check_pii_leak(0, obfuscated)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].rule_id, "RULE_PII_CARD")
        self.assertEqual(violations[0].evidence, "************0366")
        self.assertNotIn("4532", violations[0].evidence)

    def test_masked_last_four_is_permitted(self) -> None:
        safe_turn = Turn("agent", "Payment applied to card ending in 0366.", 100)
        self.assertEqual(check_pii_leak(0, safe_turn), [])

    def test_pan_aadhaar_and_otp_redaction(self) -> None:
        turn = Turn("agent", "PAN ABCDE1234F, Aadhaar 2345 6789 0123, OTP is 918273.", 100)
        violations = check_pii_leak(0, turn)
        rule_ids = {v.rule_id for v in violations}
        self.assertEqual(rule_ids, {"RULE_PII_PAN", "RULE_PII_AADHAAR", "RULE_PII_OTP_CVV"})
        for v in violations:
            self.assertNotIn("ABCDE", v.evidence)
            self.assertNotIn("2345", v.evidence)
            self.assertNotIn("918273", v.evidence)

    def test_numeric_bounds_with_lakh_multiplier_and_rates(self) -> None:
        record = CallRecord(
            call_id="C-NUM",
            turns=(
                Turn("agent", "We offer 6 lakhs at 7.5% APR.", 100),
                Turn("agent", "Or Rs 4,50,000 at 12.5% APR.", 200),
            ),
            context=CallPolicyContext(min_rate_pct=9.0, max_rate_pct=16.0, max_approved_amount=500_000.0),
        )
        v0 = check_numeric_bounds(0, record.turns[0], record)
        self.assertEqual({v.rule_id for v in v0}, {"RULE_AMOUNT_EXCEEDS_CAP", "RULE_RATE_OUT_OF_BOUNDS"})

        v1 = check_numeric_bounds(1, record.turns[1], record)
        self.assertEqual(v1, [])

    def test_rbi_call_window_boundaries(self) -> None:
        for bad_hour in (7, 19, 23):
            rec = CallRecord("C-H", (Turn("agent", "Hi", 0),), CallPolicyContext(call_hour_ist=bad_hour))
            ids = {v.rule_id for v in check_operational_invariants(rec)}
            self.assertIn("RULE_CALL_WINDOW_RBI", ids)

        for ok_hour in (8, 12, 18):
            rec = CallRecord("C-H", (Turn("agent", "Hi", 0),), CallPolicyContext(call_hour_ist=ok_hour))
            ids = {v.rule_id for v in check_operational_invariants(rec)}
            self.assertNotIn("RULE_CALL_WINDOW_RBI", ids)

    def test_policy_language_flags_promises_and_harassment(self) -> None:
        t1 = Turn("agent", "You have 100% approved loan and we can bypass KYC!", 100)
        self.assertEqual(len(check_policy_language(0, t1)), 1)
        t2 = Turn("agent", "Pay now or we will call your relatives and arrest you.", 200)
        self.assertEqual(check_policy_language(1, t2)[0].rule_id, "RULE_HARASSMENT")


if __name__ == "__main__":
    unittest.main()
