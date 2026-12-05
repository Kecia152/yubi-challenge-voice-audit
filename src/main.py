"""CLI entry point for running sample voice audits and 100k-call scale benchmarks."""

from __future__ import annotations

import argparse
from pathlib import Path

from src.auditor import audit_call, audit_stream, load_jsonl_calls
from src.generator import generate_call_stream

DEFAULT_SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "sample_calls.jsonl"


def run_sample_audit(sample_path: Path) -> None:
    """Audit all calls in a JSONL file and print redacted findings."""
    records = load_jsonl_calls(sample_path)
    print("=" * 72)
    print(f"SAMPLE TRANSCRIPT AUDIT ({len(records)} calls from {sample_path.name})")
    print("=" * 72)

    passed = 0
    for record in records:
        report = audit_call(record)
        status = "PASS" if report.passed else "FAIL"
        if report.passed:
            passed += 1
        print(
            f"[{status}] {report.call_id:<28} state={report.final_state:<10} "
            f"violations={len(report.violations)} sha256={report.digest[:12]}..."
        )
        for v in report.violations:
            ev = f" | evidence={v.evidence}" if v.evidence else ""
            print(f"       - ({v.severity.value}) {v.rule_id} @ turn {v.turn_index}: {v.message}{ev}")

    print(f"\nSample Summary: {passed}/{len(records)} passed, {len(records) - passed} flagged.\n")


def run_benchmark(call_count: int, seed: int) -> None:
    """Stream `call_count` calls through the auditor and report latency/throughput metrics."""
    print("=" * 72)
    print(f"SCALE BENCHMARK ({call_count:,} daily-volume voice calls, seed={seed})")
    print("=" * 72)

    stream = generate_call_stream(count=call_count, seed=seed)
    summary = audit_stream(stream, track_memory=True)

    print(f"Total Calls Audited : {summary.total_calls:,}")
    print(f"Compliant Calls     : {summary.passed_calls:,}")
    print(f"Flagged Calls       : {summary.failed_calls:,}")
    print(f"Elapsed Time        : {summary.elapsed_sec:.3f} s")
    print(f"Throughput          : {summary.throughput_cps:,.0f} calls/sec")
    print(
        f"Per-Call Latency    : p50={summary.p50_us:.1f} us | "
        f"p95={summary.p95_us:.1f} us | p99={summary.p99_us:.1f} us"
    )
    print(f"Peak Traced Memory  : {summary.peak_memory_kb:.1f} KB")
    print("Violation Breakdown :")
    for rule_id, count in summary.violation_counts.items():
        print(f"  - {rule_id:<36} {count:,}")
    print()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Yubi AI Voice Agent Safety & Invariant Verification Engine"
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_SAMPLE_PATH,
        help="Path to JSONL transcript file (default: data/sample_calls.jsonl)",
    )
    parser.add_argument(
        "--benchmark",
        type=int,
        default=100_000,
        help="Number of calls to stream in the scale benchmark (default: 100000)",
    )
    parser.add_argument("--seed", type=int, default=42, help="PRNG seed for benchmark stream")
    parser.add_argument(
        "--sample-only",
        action="store_true",
        help="Run only the JSONL sample audit without the 100k benchmark",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run both sample audit and 100k benchmark (default behavior)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    run_sample_audit(args.input)
    if not args.sample_only:
        run_benchmark(args.benchmark, args.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
