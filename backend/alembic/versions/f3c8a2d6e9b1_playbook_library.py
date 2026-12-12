"""Built-in playbook library: matching by rule pattern and ATT&CK technique

Revision ID: f3c8a2d6e9b1
Revises: e8c3a1f7d6b2
Create Date: 2026-12-12

"""

from alembic import op
import sqlalchemy as sa


revision = "f3c8a2d6e9b1"
down_revision = "e8c3a1f7d6b2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("playbooks", sa.Column("match_rules", sa.JSON(), nullable=True))
    op.add_column("playbooks", sa.Column("match_techniques", sa.JSON(), nullable=True))
    op.add_column("playbooks", sa.Column("frameworks", sa.JSON(), nullable=True))
    op.add_column("playbooks", sa.Column("library_key", sa.String(length=80), nullable=True))
    op.add_column("playbooks", sa.Column("library_version", sa.Integer(), nullable=True))
    op.create_index(
        "ix_playbooks_tenant_library_key", "playbooks", ["tenant_id", "library_key"], unique=True,
    )
    op.add_column(
        "organizations",
        sa.Column("playbook_library_version", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("organizations", "playbook_library_version")
    op.drop_index("ix_playbooks_tenant_library_key", table_name="playbooks")
    op.drop_column("playbooks", "library_version")
    op.drop_column("playbooks", "library_key")
    op.drop_column("playbooks", "frameworks")
    op.drop_column("playbooks", "match_techniques")
    op.drop_column("playbooks", "match_rules")
