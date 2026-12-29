"""Tests for Phase 4: Independent digital-twin outcomes, delay separation, and multi-seed evaluation."""

import json
import random

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.core.digital_twin import DeceptionDigitalTwin
from backend.database import create_schema
from backend.models.policy import RLPolicy
from scripts.run_research_evaluation import run_evaluation


def test_digital_twin_separates_delay_and_updates_actual_state():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    create_schema(engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()
    try:
        twin = DeceptionDigitalTwin(db)
        res = twin.simulate_adversary_session("botnet", policy_mode="adaptive_cmarl", rng=random.Random(123))
        assert "active_interaction_seconds" in res
        assert "artificial_delay_seconds" in res
        # Active interaction time must NOT include artificial response_delay_ms
        assert res["dwell_time_seconds"] == res["active_interaction_seconds"]

        # Verify Q-table updated actual state, not hardcoded twin_start / brute_force:high
        rows = db.query(RLPolicy).all()
        assert len(rows) > 0
        assert all("twin_start" not in row.state for row in rows)
    finally:
        db.close()
        engine.dispose()


def test_multi_seed_research_evaluation_reproducible(tmp_path):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(
        json.dumps(
            {
                "experiment_name": "test_eval",
                "version": "1.0.0",
                "seeds": [11, 12],
                "episodes_per_seed": 10,
                "policies": ["static", "random", "rule_based", "adaptive_cmarl"],
                "synthetic_simulation": True,
                "real_world_validated": False,
            }
        ),
        encoding="utf-8",
    )
    out1 = tmp_path / "out1.json"
    out2 = tmp_path / "out2.json"
    r1 = run_evaluation(cfg, out1)
    r2 = run_evaluation(cfg, out2)
    assert r1["summary"] == r2["summary"]
    assert set(r1["summary"].keys()) == {"static", "random", "rule_based", "adaptive_cmarl"}
