import time
import statistics
from typing import Dict, Any
from sqlalchemy import inspect
from sqlalchemy.orm import Session


class PRAETORResearchFramework:
    """
    Benchmarking utility for the PRAETOR platform's live RL decision path.
    """

    def __init__(self, db: Session):
        self.db = db

    def verify_schema(self) -> None:
        """Verify that required RL policy tables exist before benchmarking."""
        bind = self.db.get_bind()
        inspector = inspect(bind)
        required_tables = {"rl_policies", "deception_transitions"}
        existing_tables = set(inspector.get_table_names())
        missing = sorted(required_tables - existing_tables)
        if missing:
            raise RuntimeError(
                f"Benchmark aborted: missing required database tables: {', '.join(missing)}"
            )

    def run_scalability_stress_test(self, session_count: int = 100) -> Dict[str, Any]:
        """
        Measures RL decision latency, end-to-end step latency (decision + policy update),
        and overall step throughput under an isolated SQLite workload.
        """
        if session_count <= 0:
            raise ValueError("session_count must be positive")

        self.verify_schema()

        from backend.core.cooperative_rl_engine import (
            CooperativeRLCoordinator,
            choose_rl_action,
            serialize_state,
        )
        from backend.models.policy import RLPolicy

        # Seed a baseline policy entry so real DB policy reads are exercised
        coordinator = CooperativeRLCoordinator(self.db)
        coordinator.set_agent_q("svc", "brute_force:new:medium", "brute_force", 25.0)
        initial_policy_rows = self.db.query(RLPolicy).count()
        if initial_policy_rows < 1:
            raise RuntimeError("Policy write verification failed: rl_policies remained empty")

        decision_latencies_ms = []
        end_to_end_latencies_ms = []
        attack_types = [
            "brute_force",
            "sql_injection",
            "command_injection",
            "path_traversal",
            "port_scan",
        ]

        total_start = time.perf_counter()

        for i in range(session_count):
            attack_type = attack_types[i % len(attack_types)]
            level = "medium"
            step_start = time.perf_counter()

            # 1. Pure RL decision path
            decision_start = time.perf_counter()
            action_str, _confidence, _explored, selected = choose_rl_action(
                self.db, attack_type, i + 1, level
            )
            decision_elapsed_ms = (time.perf_counter() - decision_start) * 1000.0
            decision_latencies_ms.append(decision_elapsed_ms)

            # 2. End-to-end step includes persisting a policy update
            state_str = serialize_state(attack_type, "new" if i == 0 else "returning", level)
            coordinator.update_cooperative_rewards(state_str, selected, "terminal_state", 10.0)
            step_elapsed_ms = (time.perf_counter() - step_start) * 1000.0
            end_to_end_latencies_ms.append(step_elapsed_ms)

        total_duration_sec = time.perf_counter() - total_start
        decision_total_sec = sum(decision_latencies_ms) / 1000.0
        final_policy_rows = self.db.query(RLPolicy).count()

        return {
            "sessions_processed": session_count,
            "policy_rows_before": initial_policy_rows,
            "policy_rows_after": final_policy_rows,
            "mean_decision_latency_ms": round(statistics.mean(decision_latencies_ms), 4),
            "max_decision_latency_ms": round(max(decision_latencies_ms), 4),
            "mean_end_to_end_latency_ms": round(statistics.mean(end_to_end_latencies_ms), 4),
            "max_end_to_end_latency_ms": round(max(end_to_end_latencies_ms), 4),
            "decision_throughput_decisions_per_sec": round(
                session_count / decision_total_sec if decision_total_sec > 0 else 0.0, 2
            ),
            "session_throughput_sessions_per_sec": round(
                session_count / total_duration_sec if total_duration_sec > 0 else 0.0, 2
            ),
            "total_execution_duration_sec": round(total_duration_sec, 4),
        }
