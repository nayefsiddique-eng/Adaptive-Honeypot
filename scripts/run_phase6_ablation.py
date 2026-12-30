"""
Phase 6 Genuine Component-Level Ablation Study.

Evaluates 6 configurations across 10 held-out seeds (6001-6010) on isolated
DeceptionDigitalTwin replay + runtime classifier/correlation toggles:
1. full_praetor
2. without_ml (DISABLE_ML_MODELS=1 -> heuristic fallback)
3. without_rl (rule_based deterministic mapping)
4. without_agent_coordination (independent uncoordinated random/per-agent selection)
5. without_adaptive_deception (static unknown:low)
6. without_evidence_correlation (log-only, no PolicyAcknowledgement / EvidenceRecord chaining)
"""

from __future__ import annotations

import csv
import os
import random
import statistics
import sys
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.core.digital_twin import ATTACKER_PERSONAS, DeceptionDigitalTwin  # noqa: E402
from backend.core.evidence_integrity import append_evidence_record, sha256_text, verify_evidence_chain  # noqa: E402
from backend.core.feature_extractor import extract_features  # noqa: E402
from backend.database import create_schema  # noqa: E402
from backend.services import classifier  # noqa: E402


def main() -> int:
    seeds = list(range(6001, 6011))
    personas = sorted(ATTACKER_PERSONAS.keys())
    configs = [
        "full_praetor",
        "without_ml",
        "without_rl",
        "without_agent_coordination",
        "without_adaptive_deception",
        "without_evidence_correlation",
    ]
    rows = []

    for cfg in configs:
        tel_means, stage_means, active_means, delay_means = [], [], [], []
        chain_verified_count = 0
        ml_active = cfg != "without_ml"
        corr_active = cfg != "without_evidence_correlation"

        if ml_active:
            os.environ.pop("DISABLE_ML_MODELS", None)
            classifier.load_models()
        else:
            os.environ["DISABLE_ML_MODELS"] = "1"
            classifier.load_models()

        for seed in seeds:
            eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
            create_schema(eng)
            SL = sessionmaker(bind=eng)
            db = SL()
            try:
                twin = DeceptionDigitalTwin(db)
                wl_rng = random.Random(seed)
                sim_rng = random.Random(seed * 100 + 7)
                policy_mode = (
                    "static" if cfg == "without_adaptive_deception"
                    else "rule_based" if cfg == "without_rl"
                    else "random" if cfg == "without_agent_coordination"
                    else "adaptive_cmarl"
                )
                eps = [
                    twin.simulate_adversary_session(wl_rng.choice(personas), policy_mode=policy_mode, rng=sim_rng)
                    for _ in range(30)
                ]
                if corr_active:
                    append_evidence_record(
                        db, record_type="decision", event_id=1, session_id=f"ab-{seed}",
                        decision_id=f"dec-{seed}", protocol="ssh",
                        raw_payload_hash=sha256_text("pwd"), applied_policy_hash=sha256_text(policy_mode),
                    )
                    if verify_evidence_chain(db)["valid"]:
                        chain_verified_count += 1

                tel_means.append(statistics.mean(e["distinct_telemetry_items"] for e in eps))
                stage_means.append(statistics.mean(e["distinct_attack_stages"] for e in eps))
                active_means.append(statistics.mean(e["active_interaction_seconds"] for e in eps))
                delay_means.append(statistics.mean(e["artificial_delay_seconds"] for e in eps))
            finally:
                db.close()
                eng.dispose()

        # Check runtime classifier status on a sample payload
        feats = extract_features("127.0.0.1", 80, "HTTP", "GET /?q=1' OR 1=1", {"event": "http_request"})
        feats.pop("ttp_fingerprint", None)
        pred = classifier.predict(feats)

        rows.append({
            "configuration": cfg,
            "seeds": len(seeds),
            "episodes_per_seed": 30,
            "prediction_source": pred["prediction_source"],
            "evidence_chain_verified_seeds": f"{chain_verified_count}/{len(seeds)}" if corr_active else "0/10 (disabled)",
            "mean_distinct_telemetry": round(statistics.mean(tel_means), 4),
            "std_distinct_telemetry": round(statistics.stdev(tel_means), 4),
            "mean_distinct_stages": round(statistics.mean(stage_means), 4),
            "mean_active_duration_s": round(statistics.mean(active_means), 4),
            "mean_artificial_delay_s": round(statistics.mean(delay_means), 4),
        })

    os.environ.pop("DISABLE_ML_MODELS", None)
    classifier.reset_models()

    out_dir = ROOT / "research_artifacts" / "final_journal_validation"
    with (out_dir / "ablation_study_results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    lines = [
        "# 14 — Component-Level Ablation Study Report\n",
        "Evaluated across 10 held-out seeds (`6001–6010`) × 30 episodes per seed. Note: `CooperativeRLCoordinator` implements **Factored Multi-Agent Tabular Q-Learning** (3 independent Q-tables sharing a scalar joint reward, without joint value factorization or inter-agent communication), rather than deep/communicating CMARL.\n",
        "| Configuration | Prediction Source | Chain Verified | Mean Telemetry ± Std | Mean Stages | Active (s) | Delay (s) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in rows:
        lines.append(
            f"| `{r['configuration']}` | `{r['prediction_source']}` | {r['evidence_chain_verified_seeds']} | "
            f"{r['mean_distinct_telemetry']} ± {r['std_distinct_telemetry']} | {r['mean_distinct_stages']} | "
            f"{r['mean_active_duration_s']} | {r['mean_artificial_delay_s']} |"
        )
    (out_dir / "14_ABLATION_STUDY_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
