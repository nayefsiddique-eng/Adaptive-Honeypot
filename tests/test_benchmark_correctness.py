"""Regression tests for Phase 1: Benchmark correctness and DB error handling."""

import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from backend.core.cooperative_rl_engine import CooperativeRLCoordinator
from backend.core.research_framework import PRAETORResearchFramework
from backend.database import create_schema
from backend.models.policy import RLPolicy


def test_create_schema_registers_policy_tables():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    try:
        create_schema(engine)
        tables = set(inspect(engine).get_table_names())
        assert "rl_policies" in tables
        assert "deception_transitions" in tables
        assert "attack_logs" in tables
        assert "attacker_sessions" in tables
        assert "attacker_reputation" in tables
    finally:
        engine.dispose()


def test_benchmark_exercises_actual_policy_path(tmp_path):
    db_path = tmp_path / "bench.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    create_schema(engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()
    try:
        framework = PRAETORResearchFramework(db)
        results = framework.run_scalability_stress_test(session_count=10)
        assert results["sessions_processed"] == 10
        assert results["policy_rows_before"] >= 1
        assert results["policy_rows_after"] >= results["policy_rows_before"]
        assert db.query(RLPolicy).count() == results["policy_rows_after"]
        assert "mean_decision_latency_ms" in results
        assert "mean_end_to_end_latency_ms" in results
        assert "decision_throughput_decisions_per_sec" in results
        assert "session_throughput_sessions_per_sec" in results
        assert results["mean_end_to_end_latency_ms"] >= results["mean_decision_latency_ms"]
    finally:
        db.close()
        engine.dispose()


def test_benchmark_fails_on_missing_policy_table():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()
    try:
        framework = PRAETORResearchFramework(db)
        with pytest.raises(RuntimeError, match="rl_policies"):
            framework.run_scalability_stress_test(session_count=5)
    finally:
        db.close()
        engine.dispose()


def test_rl_coordinator_raises_on_database_error(tmp_path):
    db_path = tmp_path / "broken.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    create_schema(engine)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE rl_policies"))
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()
    try:
        coord = CooperativeRLCoordinator(db)
        with pytest.raises(SQLAlchemyError):
            coord.get_epsilon()
        with pytest.raises(SQLAlchemyError):
            coord.get_agent_q("svc", "brute_force:new:low", "brute_force")
        with pytest.raises(SQLAlchemyError):
            coord.set_agent_q("svc", "brute_force:new:low", "brute_force", 10.0)
    finally:
        db.close()
        engine.dispose()


def test_run_benchmarks_cli_nonzero_on_error(tmp_path):
    root = Path(__file__).resolve().parents[1]
    out_file = tmp_path / "bench.json"
    # Passing invalid session count (--sessions 0) must return nonzero exit code
    proc = subprocess.run(
        [sys.executable, str(root / "scripts" / "run_benchmarks.py"), "--sessions", "0", "--json-out", str(out_file)],
        cwd=root,
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert not out_file.exists()
