"""Run isolated PRAETOR RL decision & step-throughput benchmark."""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

# Ensure repository root is in sys.path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.core.research_framework import PRAETORResearchFramework
from backend.database import create_schema


def run_benchmark(session_count: int = 100, json_out: Path | None = None) -> dict:
    """Execute the scalability benchmark against a fresh isolated SQLite database."""
    with tempfile.TemporaryDirectory(prefix="praetor-bench-") as tmpdir:
        db_path = Path(tmpdir) / "benchmark_isolated.db"
        engine = create_engine(
            f"sqlite:///{db_path}",
            connect_args={"check_same_thread": False},
        )
        try:
            create_schema(engine)
            SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
            db = SessionLocal()
            try:
                framework = PRAETORResearchFramework(db)
                results = framework.run_scalability_stress_test(session_count=session_count)
            finally:
                db.close()
        finally:
            engine.dispose()

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="PRAETOR Isolated Decision Benchmark Runner")
    parser.add_argument("--sessions", type=int, default=100, help="Number of benchmark steps")
    parser.add_argument(
        "--json-out",
        type=Path,
        default=ROOT / "validation" / "benchmark_decision_results.json",
        help="Path to write JSON benchmark output",
    )
    args = parser.parse_args()

    print("[*] Initializing PRAETOR Isolated Benchmark Runner...")
    try:
        scalability = run_benchmark(session_count=args.sessions, json_out=args.json_out)
    except Exception as exc:
        print(f"[!] BENCHMARK FAILED: {exc}", file=sys.stderr)
        return 1

    print("[+] Stress & Scalability Results (isolated SQLite):")
    print(f"    Sessions Processed:                 {scalability['sessions_processed']}")
    print(f"    Policy Rows (before -> after):      {scalability['policy_rows_before']} -> {scalability['policy_rows_after']}")
    print(f"    Mean Decision Latency (RL only):    {scalability['mean_decision_latency_ms']:.4f} ms")
    print(f"    Max Decision Latency (RL only):     {scalability['max_decision_latency_ms']:.4f} ms")
    print(f"    Mean End-to-End Step Latency:       {scalability['mean_end_to_end_latency_ms']:.4f} ms")
    print(f"    Max End-to-End Step Latency:        {scalability['max_end_to_end_latency_ms']:.4f} ms")
    print(f"    Decision Throughput:                {scalability['decision_throughput_decisions_per_sec']:.2f} decisions/sec")
    print(f"    Session Step Throughput:            {scalability['session_throughput_sessions_per_sec']:.2f} sessions/sec")
    print(f"    Total Execution Duration:           {scalability['total_execution_duration_sec']:.4f} s")
    print(f"    JSON output saved to:               {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
