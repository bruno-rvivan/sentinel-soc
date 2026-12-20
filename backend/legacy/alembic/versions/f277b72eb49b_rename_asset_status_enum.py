"""rename asset status enum

Revision ID: f277b72eb49b
Revises: cdcf191c4f9b
Create Date: 2026-12-07 18:05:30.337837

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f277b72eb49b'
down_revision: Union[str, Sequence[str], None] = 'cdcf191c4f9b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        "ALTER TYPE status_enum RENAME TO asset_status_enum"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TYPE asset_status_enum RENAME TO status_enum"
    )
