"""Reproducible CMARL ablation study on isolated DeceptionDigitalTwin replay."""

import csv
import random
import statistics
import sys
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.core.digital_twin import ATTACKER_PERSONAS, DeceptionDigitalTwin  # noqa: E402
from backend.database import create_schema  # noqa: E402


def main() -> int:
    seeds = [501, 502, 503, 504, 505, 506, 507, 508, 509, 510]
    policies = ["static", "random", "rule_based", "adaptive_cmarl"]
    personas = sorted(ATTACKER_PERSONAS.keys())
    rows = []

    for policy in policies:
        tel_means, stage_means, active_means, delay_means = [], [], [], []
        for seed in seeds:
            eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
            create_schema(eng)
            SL = sessionmaker(bind=eng)
            db = SL()
            try:
                twin = DeceptionDigitalTwin(db)
                wl_rng = random.Random(seed)
                sim_rng = random.Random(seed * 100 + 3)
                eps = [
                    twin.simulate_adversary_session(wl_rng.choice(personas), policy_mode=policy, rng=sim_rng)
                    for _ in range(50)
                ]
                tel_means.append(statistics.mean(e["distinct_telemetry_items"] for e in eps))
                stage_means.append(statistics.mean(e["distinct_attack_stages"] for e in eps))
                active_means.append(statistics.mean(e["active_interaction_seconds"] for e in eps))
                delay_means.append(statistics.mean(e["artificial_delay_seconds"] for e in eps))
            finally:
                db.close()
                eng.dispose()
        rows.append({
            "configuration": policy,
            "seeds": len(seeds),
            "episodes_per_seed": 50,
            "mean_distinct_telemetry": round(statistics.mean(tel_means), 4),
            "std_distinct_telemetry": round(statistics.stdev(tel_means), 4),
            "mean_distinct_stages": round(statistics.mean(stage_means), 4),
            "mean_active_duration_s": round(statistics.mean(active_means), 4),
            "mean_artificial_delay_s": round(statistics.mean(delay_means), 4),
        })

    out = ROOT / "journal_validation" / "ABLATION_STUDY.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
