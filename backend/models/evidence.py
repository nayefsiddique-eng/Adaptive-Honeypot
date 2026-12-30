"""ORM models for append-only forensic evidence chaining, checkpoints, and policy acks."""

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, JSON, String, Text
from sqlalchemy.sql import func

from backend.database import Base


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id = Column(Integer, primary_key=True, index=True)
    sequence_index = Column(Integer, unique=True, index=True, nullable=False)
    record_type = Column(String, nullable=False)  # "decision" | "acknowledgement"
    event_id = Column(Integer, index=True, nullable=True)
    session_id = Column(String, index=True, nullable=False)
    connection_id = Column(String, index=True, nullable=True)
    connection_seq = Column(Integer, nullable=True)
    decision_id = Column(String, index=True, nullable=False)
    protocol = Column(String, nullable=False)
    raw_payload_hash = Column(String, nullable=False)
    applied_policy_hash = Column(String, nullable=False)
    observed_response_hash = Column(String, nullable=False, default="")
    fallback_used = Column(Boolean, nullable=False, default=False)
    timing_scope = Column(String, nullable=False, default="current_interaction")
    canonical_payload = Column(Text, nullable=False)
    selected_policy_json = Column(Text, nullable=True)
    prev_hash = Column(String, nullable=False)
    record_hash = Column(String, unique=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class EvidenceCheckpoint(Base):
    __tablename__ = "evidence_checkpoints"

    id = Column(Integer, primary_key=True, index=True)
    start_seq = Column(Integer, nullable=False)
    end_seq = Column(Integer, nullable=False)
    record_count = Column(Integer, nullable=False)
    head_hash = Column(String, nullable=False)
    tail_hash = Column(String, nullable=False)
    checkpoint_hash = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class PolicyAcknowledgement(Base):
    __tablename__ = "policy_acknowledgements"

    id = Column(Integer, primary_key=True, index=True)
    decision_id = Column(String, index=True, nullable=False)
    session_id = Column(String, index=True, nullable=False)
    connection_id = Column(String, index=True, nullable=True)
    connection_seq = Column(Integer, nullable=True)
    event_id = Column(Integer, index=True, nullable=True)
    protocol = Column(String, nullable=False)
    applied_profile = Column(String, nullable=False)
    applied_level = Column(String, nullable=False)
    applied_delay_ms = Column(Integer, nullable=False, default=0)
    applied_banner = Column(String, nullable=True)
    applied_decoy_files = Column(JSON, nullable=False, default=list)
    fallback_used = Column(Boolean, nullable=False, default=False)
    fallback_reason = Column(String, nullable=True)
    observed_response_hash = Column(String, nullable=False)
    canonical_response_hash = Column(String, nullable=True)
    server_response_b64 = Column(Text, nullable=True)
    timing_scope = Column(String, nullable=False, default="current_interaction")
    ack_latency_ms = Column(Float, nullable=False, default=0.0)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
