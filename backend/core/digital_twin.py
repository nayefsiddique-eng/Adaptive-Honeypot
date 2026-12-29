"""Deception Digital Twin simulator with independent telemetry outcomes and proper RL credit attribution."""

from __future__ import annotations

import random
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

import backend.core.cooperative_rl_engine as coop_rl
import backend.core.decision_engine as decision_engine
from backend.models.attack import AttackLog
from backend.models.session import AttackerSession

# Attacker persona profiles for isolated replay scenarios
ATTACKER_PERSONAS: Dict[str, Dict[str, Any]] = {
    "script_kiddie": {
        "persistence": 0.20,
        "speed_delay": 2.0,
        "delay_tolerance_ms": 800,
        "requires_creds": False,
        "requires_files": False,
        "attack_types": ["port_scan", "xss"],
        "description": "Automated public tooling; abandons slow or unresponsive targets quickly",
    },
    "botnet": {
        "persistence": 0.50,
        "speed_delay": 0.1,
        "delay_tolerance_ms": 1500,
        "requires_creds": True,
        "requires_files": False,
        "attack_types": ["brute_force", "port_scan"],
        "description": "High-speed automated credential stuffing and scanning",
    },
    "insider": {
        "persistence": 0.70,
        "speed_delay": 1.5,
        "delay_tolerance_ms": 2500,
        "requires_creds": False,
        "requires_files": True,
        "attack_types": ["path_traversal", "command_injection"],
        "description": "Targeted file exploration seeking configuration keys",
    },
    "red_team": {
        "persistence": 0.85,
        "speed_delay": 1.0,
        "delay_tolerance_ms": 3000,
        "requires_creds": False,
        "requires_files": True,
        "attack_types": ["sql_injection", "path_traversal", "command_injection"],
        "description": "Methodical multi-stage probing seeking data extracts",
    },
    "apt": {
        "persistence": 0.95,
        "speed_delay": 0.5,
        "delay_tolerance_ms": 3000,
        "requires_creds": True,
        "requires_files": True,
        "attack_types": ["sql_injection", "command_injection", "malware_delivery"],
        "description": "Persistent multi-stage intruder attempting payload delivery",
    },
}


def _evaluate_surface_engagement(
    persona: Dict[str, Any],
    deception_profile: Dict[str, Any],
    attack: str,
    rng: random.Random,
) -> Dict[str, Any]:
    """
    Independent environment response model based on observable decoy surface properties
    (credential acceptance, decoy files, fake services, and latency tolerance) rather than
    hardcoded profile-name equality.
    """
    delay_ms = int(deception_profile.get("response_delay_ms", 0))
    tolerance_ms = int(persona.get("delay_tolerance_ms", 2000))
    accepts_creds = bool(deception_profile.get("fake_credentials_accepted", False))
    decoy_files = list(deception_profile.get("decoy_files", []))
    fake_services = list(deception_profile.get("fake_services", []))

    # Latency penalty: excessive artificial delay can cause impatient adversaries to drop
    latency_ok = delay_ms <= tolerance_ms

    # Surface relevance: does the decoy expose artifacts relevant to the adversary's objective?
    surface_signals = 0
    if fake_services:
        surface_signals += 1
    if persona.get("requires_creds") and accepts_creds:
        surface_signals += 1
    if persona.get("requires_files") and len(decoy_files) > 0:
        surface_signals += 1
    if attack in {"sql_injection", "xss", "path_traversal"} and any("http" in s for s in fake_services):
        surface_signals += 1
    if attack in {"brute_force", "command_injection"} and accepts_creds:
        surface_signals += 1

    telemetry_items = 1 + (1 if surface_signals >= 2 else 0) + (1 if decoy_files and persona.get("requires_files") else 0)

    # Continuation probability depends on persistence, surface plausibility, and latency tolerance
    stay_prob = float(persona["persistence"])
    if not latency_ok:
        stay_prob *= 0.45
    if surface_signals >= 2:
        stay_prob = min(0.98, stay_prob + 0.15)
    else:
        stay_prob *= 0.65

    continues = rng.random() < stay_prob
    return {
        "telemetry_items": telemetry_items,
        "continues": continues,
        "latency_ok": latency_ok,
        "surface_signals": surface_signals,
    }


class DeceptionDigitalTwin:
    """
    Isolated deception experimentation sandbox for comparing baseline policies
    and running offline CMARL training without live attack traffic.
    """

    def __init__(self, db: Session):
        self.db = db

    def _select_policy_action(
        self,
        policy_mode: str,
        attack: str,
        step: int,
        rng: random.Random,
    ) -> tuple[str, Dict[str, str], str]:
        history_bucket = "new" if step == 0 else "returning"
        state_str = coop_rl.serialize_state(attack, history_bucket, "low")

        if policy_mode == "static":
            selected = {"network": "low", "service": "unknown", "intel": "log_keystrokes"}
            return "unknown:low", selected, state_str

        if policy_mode == "random":
            svc = rng.choice(coop_rl.SERVICE_ACTIONS)
            net = rng.choice(coop_rl.NETWORK_ACTIONS)
            intl = rng.choice(coop_rl.INTEL_ACTIONS)
            selected = {"network": net, "service": svc, "intel": intl}
            return f"{svc}:{net}", selected, state_str

        if policy_mode == "rule_based":
            svc = attack if attack in decision_engine.DECEPTION_PROFILES else "unknown"
            net = "medium"
            selected = {"network": net, "service": svc, "intel": "enrich_metadata"}
            return f"{svc}:{net}", selected, state_str

        # Default: adaptive_cmarl
        coordinator = coop_rl.CooperativeRLCoordinator(self.db, rng=rng)
        coexistence_action, selected, _ = coordinator.select_coordinated_strategy(state_str)
        return coexistence_action, selected, state_str

    def simulate_adversary_session(
        self,
        persona_key: str,
        policy_mode: str = "adaptive_cmarl",
        rng: Optional[random.Random] = None,
    ) -> Dict[str, Any]:
        """
        Simulate one isolated adversary session under the chosen policy_mode.
        Separates active interaction time from artificial response delay.
        """
        local_rng = rng or random.Random()
        persona = ATTACKER_PERSONAS.get(persona_key, ATTACKER_PERSONAS["script_kiddie"])
        attack_chain = list(persona["attack_types"])

        session_id = f"twin_sess_{local_rng.randint(100000, 999999)}_{local_rng.randint(100, 999)}"
        ip_address = f"192.168.10.{local_rng.randint(10, 250)}"

        session = AttackerSession(
            session_id=session_id,
            ip_address=ip_address,
            is_active=True,
            rl_state="start",
            rl_action="default:low",
            rl_network_action="default:low",
            rl_intel_action="log_keystrokes",
        )
        self.db.add(session)
        self.db.commit()

        active_interaction_seconds = 0.0
        artificial_delay_seconds = 0.0
        distinct_telemetry: set[str] = set()
        distinct_stages: set[str] = set()
        depth = 0
        step_transitions: List[tuple[str, Dict[str, str], float]] = []

        for step, attack in enumerate(attack_chain):
            depth += 1
            coexistence_action, selected_agents, state_str = self._select_policy_action(
                policy_mode, attack, step, local_rng
            )
            chosen_profile = coexistence_action.split(":")[0]

            payload = f"Simulated {persona_key}:{attack}:step_{step}"
            log = AttackLog(
                session_id=session_id,
                ip_address=ip_address,
                port=80,
                protocol="TCP",
                attack_type=attack,
                raw_payload=payload,
                confidence=0.90,
                risk_score=75.0,
            )
            self.db.add(log)

            deception_profile = decision_engine.get_deception_profile(chosen_profile)
            outcome = _evaluate_surface_engagement(persona, deception_profile, attack, local_rng)

            active_interaction_seconds += float(persona["speed_delay"])
            artificial_delay_seconds += float(deception_profile.get("response_delay_ms", 0)) / 1000.0

            distinct_stages.add(attack)
            for idx in range(outcome["telemetry_items"]):
                distinct_telemetry.add(f"{attack}:artifact_{idx}")

            step_reward = float(outcome["telemetry_items"] * 3.0) + (2.0 if outcome["continues"] else -2.0)
            step_transitions.append((state_str, selected_agents, step_reward))

            if not outcome["continues"]:
                break

        session.is_active = False
        session.session_duration = round(active_interaction_seconds, 4)
        session.interaction_depth = depth
        session.rl_deception_score = round(len(distinct_stages) / len(attack_chain), 4) if attack_chain else 0.0
        if step_transitions:
            last_state, last_actions, _ = step_transitions[-1]
            session.rl_state = last_state
            session.rl_action = f"{last_actions['service']}:{last_actions['network']}"
            session.rl_network_action = last_actions["network"]
            session.rl_intel_action = last_actions["intel"]
        self.db.commit()

        # Perform proper per-step credit attribution for adaptive_cmarl
        if policy_mode == "adaptive_cmarl":
            coordinator = coop_rl.CooperativeRLCoordinator(self.db)
            for idx, (state_str, actions_dict, step_reward) in enumerate(step_transitions):
                next_state = step_transitions[idx + 1][0] if idx + 1 < len(step_transitions) else "terminal_state"
                coordinator.update_cooperative_rewards(state_str, actions_dict, next_state, step_reward)

        return {
            "session_id": session_id,
            "persona": persona_key,
            "policy_mode": policy_mode,
            "active_interaction_seconds": round(active_interaction_seconds, 4),
            "artificial_delay_seconds": round(artificial_delay_seconds, 4),
            "dwell_time_seconds": round(active_interaction_seconds, 4),
            "interaction_depth": depth,
            "distinct_telemetry_items": len(distinct_telemetry),
            "distinct_attack_stages": len(distinct_stages),
            "deception_success_ratio": session.rl_deception_score,
            "intelligence_points_collected": len(distinct_telemetry),
        }

    def run_offline_rl_training(self, episodes: int = 50, seed: Optional[int] = None) -> List[Dict[str, Any]]:
        """Run offline batch simulations across personas to populate Q-learning tables."""
        local_rng = random.Random(seed) if seed is not None else random.Random()
        personas = list(ATTACKER_PERSONAS.keys())
        results = []
        for _ in range(episodes):
            p = local_rng.choice(personas)
            results.append(self.simulate_adversary_session(p, policy_mode="adaptive_cmarl", rng=local_rng))
        return results
