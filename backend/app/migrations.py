"""Bring a database to the current schema with Alembic, including databases that pre-date Alembic."""

import logging
import os
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

logger = logging.getLogger(__name__)

BASELINE = "0001"
_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# columns added over the project's life before Alembic: name -> DDL type
_LEGACY_COLUMNS = {
    "thread_id": "VARCHAR(64)",
    "user_id": "VARCHAR(128)",
    "role": "VARCHAR(64)",
    "resolved_by": "VARCHAR(128)",
    "latency_ms": "FLOAT",
    "status": "VARCHAR(20) DEFAULT 'COMPLETED'",
    "final_response": "TEXT",
    "triggered_detectors": "JSON",
    "tool_calls_attempted": "JSON",
}


def alembic_config(connection: Any = None) -> Config:
    cfg = Config(os.path.join(_HERE, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(_HERE, "alembic"))
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def _adopt_pre_alembic_database(engine: Engine) -> None:
    """A database created by an older version has the tables but no version marker.

    Bring it up to the baseline schema (add columns / tables it lacks, keeping every row), then stamp it, so
    Alembic takes over from there.
    """
    from app.database import Base

    with engine.begin() as conn:
        existing = {c["name"] for c in inspect(conn).get_columns("security_audit_logs")}
        for name, ddl in _LEGACY_COLUMNS.items():
            if name not in existing:
                logger.info("Adopting pre-Alembic database: adding column %s", name)
                conn.execute(text(f"ALTER TABLE security_audit_logs ADD COLUMN {name} {ddl}"))
        Base.metadata.create_all(bind=conn)  # only creates what is missing (e.g. pending_runs, indexes of new tables)
        for idx in Base.metadata.tables["security_audit_logs"].indexes:
            idx.create(bind=conn, checkfirst=True)
        command.stamp(alembic_config(conn), BASELINE)


def upgrade_database(engine: Engine, revision: str = "head") -> None:
    """Idempotent: creates a new database, adopts an old one, and applies pending migrations to a current one."""
    tables = set(inspect(engine).get_table_names())
    if "alembic_version" not in tables and "security_audit_logs" in tables:
        _adopt_pre_alembic_database(engine)
    with engine.begin() as conn:
        command.upgrade(alembic_config(conn), revision)
