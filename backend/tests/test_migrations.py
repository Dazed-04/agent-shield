import os
import subprocess
import sys

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from app.database import Base
from app.migrations import BASELINE, upgrade_database

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def eng(tmp_path):
    e = create_engine(f"sqlite:///{tmp_path}/m.db")
    yield e
    e.dispose()


def version(e):
    with e.connect() as c:
        return c.execute(text("SELECT version_num FROM alembic_version")).scalar()


def test_a_new_database_is_built_by_the_migrations_and_matches_the_models_exactly(eng):
    upgrade_database(eng)
    assert version(eng) == BASELINE
    with eng.connect() as c:
        diff = compare_metadata(MigrationContext.configure(c, opts={"compare_type": True}), Base.metadata)
    assert diff == []  # if a model changes without a migration, this fails


def test_upgrading_twice_changes_nothing(eng):
    upgrade_database(eng)
    upgrade_database(eng)
    assert version(eng) == BASELINE


def test_a_database_from_before_alembic_keeps_every_row_and_is_adopted(eng):
    # the oldest layout: no thread, user, status, reply or latency columns, and no pending_runs table
    with eng.begin() as c:
        c.execute(text("CREATE TABLE security_audit_logs (id INTEGER PRIMARY KEY, prompt TEXT NOT NULL, risk_score FLOAT NOT NULL, "
                       "decision VARCHAR(20) NOT NULL, justification TEXT NOT NULL, timestamp DATETIME)"))
        c.execute(text("INSERT INTO security_audit_logs (prompt, risk_score, decision, justification) VALUES ('old prompt', 12.5, 'ALLOW', 'fine')"))
    upgrade_database(eng)
    insp = inspect(eng)
    assert {"thread_id", "user_id", "status", "final_response", "latency_ms"} <= {c["name"] for c in insp.get_columns("security_audit_logs")}
    assert "pending_runs" in insp.get_table_names() and version(eng) == BASELINE
    with eng.connect() as c:
        assert c.execute(text("SELECT prompt, risk_score FROM security_audit_logs")).one() == ("old prompt", 12.5)


def test_a_current_database_created_without_alembic_is_adopted_not_rebuilt(eng):
    Base.metadata.create_all(bind=eng)  # how every version up to now created it
    with eng.begin() as c:
        c.execute(text("INSERT INTO security_audit_logs (prompt, risk_score, decision, justification) VALUES ('keep me', 1, 'ALLOW', 'j')"))
    upgrade_database(eng)
    assert version(eng) == BASELINE
    with eng.connect() as c:
        assert c.execute(text("SELECT prompt FROM security_audit_logs")).scalar() == "keep me"


def test_the_baseline_can_be_undone(eng):
    from alembic import command

    from app.migrations import alembic_config

    upgrade_database(eng)
    with eng.begin() as c:
        command.downgrade(alembic_config(c), "base")
    assert {"security_audit_logs", "pending_runs"}.isdisjoint(inspect(eng).get_table_names())


def test_the_alembic_command_line_works_against_DATABASE_URL(tmp_path):
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{tmp_path}/cli.db"}
    run = lambda *a: subprocess.run([sys.executable, "-m", "alembic", *a], cwd=BACKEND, env=env, capture_output=True, text=True)  # noqa: E731
    up = run("upgrade", "head")
    assert up.returncode == 0, up.stderr
    cur = run("current")
    assert cur.returncode == 0 and f"{BASELINE} (head)" in cur.stdout + cur.stderr
    assert run("check").returncode == 0  # models and migrations agree


def test_migrations_build_the_schema_on_the_configured_database():
    """Runs on SQLite by default and on Postgres when TEST_DATABASE_URL points at one (the CI Postgres job)."""
    from app.database import engine

    Base.metadata.drop_all(bind=engine)
    with engine.begin() as c:
        c.execute(text("DROP TABLE IF EXISTS alembic_version"))
    upgrade_database(engine)
    assert version(engine) == BASELINE
    with engine.connect() as c:
        assert compare_metadata(MigrationContext.configure(c, opts={"compare_type": True}), Base.metadata) == []
    upgrade_database(engine)  # and re-running is harmless
