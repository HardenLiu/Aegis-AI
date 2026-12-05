"""V1.1 evidence-gate status column on vulnerabilities.

Revision ID: c1d2e3f4a5b6
Revises: b7c9e1d2a3f4
Create Date: 2026-11-29 11:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c1d2e3f4a5b6'
down_revision: Union[str, None] = 'b7c9e1d2a3f4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('vulnerabilities', sa.Column('evidence_status', sa.String(length=32), nullable=False, server_default='unassessed'))


def downgrade() -> None:
    op.drop_column('vulnerabilities', 'evidence_status')
