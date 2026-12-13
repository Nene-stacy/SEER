"""Remember the last authenticator code period used, so codes work once.

Revision ID: a7d4e1c9b3f2
Revises: f3c8a2d6e9b1
"""

import sqlalchemy as sa
from alembic import op

revision = "a7d4e1c9b3f2"
down_revision = "f3c8a2d6e9b1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_last_step", sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "totp_last_step")
