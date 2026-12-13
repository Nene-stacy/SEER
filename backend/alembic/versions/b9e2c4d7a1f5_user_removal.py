"""Mark people removed from their organization.

Revision ID: b9e2c4d7a1f5
Revises: a7d4e1c9b3f2
"""

import sqlalchemy as sa
from alembic import op

revision = "b9e2c4d7a1f5"
down_revision = "a7d4e1c9b3f2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "removed_at")
