from sqlalchemy import create_engine, text, inspect
from sqlalchemy.orm import declarative_base
from sqlalchemy.orm import sessionmaker
from backend.config import settings

from sqlalchemy import event

engine = create_engine(settings.DATABASE_URL, connect_args={"check_same_thread": False, "timeout": 30.0})

@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def register_models():
    """Import all ORM models so SQLAlchemy Base.metadata knows every table."""
    from backend.models import attack, session, reputation, policy  # noqa: F401


def create_schema(bind_engine=None):
    """Register all ORM models and create tables on the target engine."""
    register_models()
    Base.metadata.create_all(bind=bind_engine or engine)


def init_db():
    create_schema(engine)
    migrate_db()

def migrate_db():
    inspector = inspect(engine)
    tables = inspector.get_table_names()
    
    if "attack_logs" in tables:
        columns = [c['name'] for c in inspector.get_columns('attack_logs')]
        with engine.begin() as conn:
            if 'session_id' not in columns:
                conn.execute(text("ALTER TABLE attack_logs ADD COLUMN session_id VARCHAR"))
            if 'city' not in columns:
                conn.execute(text("ALTER TABLE attack_logs ADD COLUMN city VARCHAR"))
            if 'latitude' not in columns:
                conn.execute(text("ALTER TABLE attack_logs ADD COLUMN latitude FLOAT"))
            if 'longitude' not in columns:
                conn.execute(text("ALTER TABLE attack_logs ADD COLUMN longitude FLOAT"))
            if 'response_time_ms' not in columns:
                conn.execute(text("ALTER TABLE attack_logs ADD COLUMN response_time_ms FLOAT DEFAULT 0.0"))
            if 'ttp_fingerprint' not in columns:
                conn.execute(text("ALTER TABLE attack_logs ADD COLUMN ttp_fingerprint JSON"))
            if 'connection_id' not in columns:
                conn.execute(text("ALTER TABLE attack_logs ADD COLUMN connection_id VARCHAR"))
            if 'connection_seq' not in columns:
                conn.execute(text("ALTER TABLE attack_logs ADD COLUMN connection_seq INTEGER"))

    for ev_table in ("evidence_records", "policy_acknowledgements"):
        if ev_table in tables:
            ev_cols = [c['name'] for c in inspector.get_columns(ev_table)]
            with engine.begin() as conn:
                if 'connection_id' not in ev_cols:
                    conn.execute(text(f"ALTER TABLE {ev_table} ADD COLUMN connection_id VARCHAR"))
                if 'connection_seq' not in ev_cols:
                    conn.execute(text(f"ALTER TABLE {ev_table} ADD COLUMN connection_seq INTEGER"))
                if ev_table == "evidence_records" and 'selected_policy_json' not in ev_cols:
                    conn.execute(text("ALTER TABLE evidence_records ADD COLUMN selected_policy_json TEXT"))
                if ev_table == "policy_acknowledgements" and 'canonical_response_hash' not in ev_cols:
                    conn.execute(text("ALTER TABLE policy_acknowledgements ADD COLUMN canonical_response_hash VARCHAR"))
                if ev_table == "policy_acknowledgements" and 'server_response_b64' not in ev_cols:
                    conn.execute(text("ALTER TABLE policy_acknowledgements ADD COLUMN server_response_b64 TEXT"))
                
    if "attacker_sessions" in tables:
        columns = [c['name'] for c in inspector.get_columns('attacker_sessions')]
        with engine.begin() as conn:
            if 'session_duration' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN session_duration FLOAT DEFAULT 0.0"))
            if 'commands_issued' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN commands_issued JSON"))
            if 'payload_hashes' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN payload_hashes JSON"))
            if 'interaction_depth' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN interaction_depth INTEGER DEFAULT 0"))
            if 'deception_score_avg' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN deception_score_avg FLOAT DEFAULT 0.0"))
            if 'attack_chain_name' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN attack_chain_name VARCHAR"))
            if 'attack_chain_progress' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN attack_chain_progress INTEGER DEFAULT 0"))
            if 'llm_summary' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN llm_summary JSON"))
            if 'rl_state' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN rl_state VARCHAR"))
            if 'rl_action' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN rl_action VARCHAR"))
            if 'rl_network_action' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN rl_network_action VARCHAR"))
            if 'rl_intel_action' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN rl_intel_action VARCHAR"))
            if 'rl_deception_score' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN rl_deception_score FLOAT"))
            if 'rl_reward' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN rl_reward FLOAT"))
            if 'fingerprinting_attempts' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN fingerprinting_attempts INTEGER NOT NULL DEFAULT 0"))
            if 'download_attempts' not in columns:
                conn.execute(text("ALTER TABLE attacker_sessions ADD COLUMN download_attempts INTEGER NOT NULL DEFAULT 0"))

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.rollback()
        db.close()