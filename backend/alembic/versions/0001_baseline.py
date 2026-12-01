"""Baseline: the schema as of per-session memory (audit log + frozen approval runs).

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_audit_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("thread_id", sa.String(64)),
        sa.Column("user_id", sa.String(128)),
        sa.Column("role", sa.String(64)),
        sa.Column("timestamp", sa.DateTime()),
        sa.Column("prompt", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("decision", sa.String(20), nullable=False),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("triggered_detectors", sa.JSON()),
        sa.Column("tool_calls_attempted", sa.JSON()),
        sa.Column("final_response", sa.Text()),
        sa.Column("status", sa.String(20)),
        sa.Column("resolved_by", sa.String(128)),
        sa.Column("latency_ms", sa.Float()),
    )
    for col in ("id", "thread_id", "user_id", "timestamp", "decision", "status"):
        op.create_index(f"ix_security_audit_logs_{col}", "security_audit_logs", [col])
    op.create_index("ix_audit_thread_id_id", "security_audit_logs", ["thread_id", "id"])
    op.create_table(
        "pending_runs",
        sa.Column("log_id", sa.Integer(), sa.ForeignKey("security_audit_logs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("state", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime()),
    )


def downgrade() -> None:
    op.drop_table("pending_runs")
    op.drop_table("security_audit_logs")
