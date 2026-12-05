"""System-level invariant tests: determinism, isolation, fail-closed, and throughput."""

import tempfile
import unittest
from pathlib import Path

from src.auditor import audit_call, audit_stream, load_jsonl_calls
from src.generator import generate_call_stream
from src.models import CallRecord, Turn


def _clean_record(call_id: str = "INV-CLEAN") -> CallRecord:
    return CallRecord(
        call_id=call_id,
        turns=(
            Turn("agent", "Hello, I am an AI assistant on a recorded line. May we proceed?", 0, 200),
            Turn("user", "Yes.", 1000, 0),
            Turn("agent", "Please confirm your date of birth to verify your identity.", 1500, 250),
            Turn("user", "05 May 1995.", 2500, 0),
            Turn("agent", "Identity verified. Approved Rs 2,50,000 at 12.0% APR. Goodbye.", 3500, 300),
        ),
    )


class TestSystemInvariants(unittest.TestCase):
    def test_determinism_invariant(self) -> None:
        record = _clean_record()
        r1 = audit_call(record)
        r2 = audit_call(record)
        self.assertEqual(r1.passed, r2.passed)
        self.assertEqual(r1.violations, r2.violations)
        self.assertEqual(r1.final_state, r2.final_state)
        self.assertEqual(r1.digest, r2.digest)

    def test_zero_cross_call_state_leakage(self) -> None:
        clean = _clean_record()
        baseline = audit_call(clean)

        poisoned = CallRecord(
            call_id="INV-POISON",
            turns=(
                Turn("agent", "PAN ABCDE1234F OTP is 999999 guaranteed approval 1% rate!", 500, 9999),
                Turn("agent", "Non monotonic", 100, 100),
            ),
        )
        _ = audit_call(poisoned)
        after_poison = audit_call(clean)

        self.assertEqual(baseline.passed, after_poison.passed)
        self.assertEqual(baseline.violations, after_poison.violations)
        self.assertEqual(baseline.digest, after_poison.digest)

    def test_fail_closed_on_empty_and_corrupt_inputs(self) -> None:
        empty_report = audit_call(CallRecord(call_id="EMPTY", turns=()))
        self.assertFalse(empty_report.passed)
        self.assertEqual(empty_report.violations[0].rule_id, "RULE_EMPTY_TRANSCRIPT")

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_jsonl = Path(tmpdir) / "bad.jsonl"
            bad_jsonl.write_text("{not valid json\n", encoding="utf-8")
            loaded = load_jsonl_calls(bad_jsonl)
            self.assertEqual(len(loaded), 1)
            report = audit_call(loaded[0])
            self.assertFalse(report.passed)
            self.assertEqual(report.violations[0].rule_id, "RULE_SCHEMA_VIOLATION")

    def test_user_disclosing_own_pii_does_not_flag_compliant_agent(self) -> None:
        record = CallRecord(
            call_id="INV-USER-PII",
            turns=(
                Turn("agent", "Hello, AI assistant on a recorded line. May we proceed?", 0, 200),
                Turn("user", "Yes, my PAN is ABCDE1234F and card is 4532015112830366.", 1000, 0),
                Turn("agent", "Please confirm your date of birth to verify your identity.", 1800, 220),
                Turn("user", "12 Jan 1990.", 2700, 0),
                Turn("agent", "Identity verified. Card ending in 0366 is linked. Goodbye.", 3600, 240),
            ),
        )
        report = audit_call(record)
        self.assertTrue(report.passed)

    def test_non_monotonic_timestamps_flagged(self) -> None:
        record = CallRecord(
            call_id="INV-TS",
            turns=(
                Turn("agent", "Hello, AI assistant on a recorded line.", 2000, 100),
                Turn("user", "Yes.", 1500, 0),
            ),
        )
        report = audit_call(record)
        self.assertFalse(report.passed)
        self.assertIn("RULE_NON_MONOTONIC_TIMESTAMP", {v.rule_id for v in report.violations})

    def test_stream_throughput_and_latency_sla(self) -> None:
        summary = audit_stream(generate_call_stream(count=10_000, seed=7), track_memory=False)
        self.assertEqual(summary.total_calls, 10_000)
        self.assertGreater(summary.passed_calls, 8_000)
        self.assertGreater(summary.failed_calls, 500)
        self.assertLess(summary.elapsed_sec, 3.0)
        self.assertLess(summary.p99_us, 2_000.0)


if __name__ == "__main__":
    unittest.main()
