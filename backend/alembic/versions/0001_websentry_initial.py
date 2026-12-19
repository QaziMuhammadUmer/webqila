"""Initial WebSentry 14-table schema (MySQL HeatWave & SQLite dev compatible).

Revision ID: 0001_websentry_initial
Revises:
Create Date: 2026-12-18
"""

from typing import Sequence, Union

from alembic import op

from backend.app.db.session import Base
from backend.app.models import entities  # noqa: F401 — ensure all 14 tables registered

revision: str = "0001_websentry_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
