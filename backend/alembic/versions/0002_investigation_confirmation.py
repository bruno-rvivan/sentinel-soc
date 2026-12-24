"""add human confirmation fields to investigations

Revision ID: 0002_confirmation
Revises: 0001_local
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0002_confirmation"
down_revision: Union[str, Sequence[str], None] = "0001_local"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("investigations", sa.Column("confirmed_by", sa.String(length=120), nullable=True))
    op.add_column("investigations", sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("investigations", "confirmed_at")
    op.drop_column("investigations", "confirmed_by")
