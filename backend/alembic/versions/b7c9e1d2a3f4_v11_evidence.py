"""V1.1 evidence intelligence: integrity, classification, relations, reviews.

Revision ID: b7c9e1d2a3f4
Revises: d9e34e83f8cb
Create Date: 2026-11-29 10:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'b7c9e1d2a3f4'
down_revision: Union[str, None] = 'd9e34e83f8cb'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- extend evidence (additive, backward compatible) ---
    # batch_alter_table keeps the self-referential FK portable across dialects
    # (SQLite needs copy-and-move; Postgres emits inline ALTER).
    with op.batch_alter_table('evidence') as batch:
        batch.add_column(sa.Column('request_hash', sa.String(length=64), nullable=False, server_default=''))
        batch.add_column(sa.Column('response_hash', sa.String(length=64), nullable=False, server_default=''))
        batch.add_column(sa.Column('content_hash', sa.String(length=64), nullable=False, server_default=''))
        batch.add_column(sa.Column('evidence_level', sa.String(length=16), nullable=False, server_default='E0'))
        batch.add_column(sa.Column('evidence_class', sa.String(length=16), nullable=False, server_default='raw'))
        batch.add_column(sa.Column('schema_version', sa.String(length=16), nullable=False, server_default='1.1'))
        batch.add_column(sa.Column('observation', sa.JSON(), nullable=False, server_default=sa.text("'{}'")))
        batch.add_column(sa.Column('revision', sa.Integer(), nullable=False, server_default='1'))
        batch.add_column(sa.Column('supersedes_id', sa.Integer(), nullable=True))
        batch.create_foreign_key('fk_evidence_supersedes', 'evidence', ['supersedes_id'], ['id'], ondelete='SET NULL')

    # --- evidence relations ---
    op.create_table(
        'evidence_relations',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('vulnerability_id', sa.Integer(), nullable=False),
        sa.Column('evidence_id', sa.Integer(), nullable=False),
        sa.Column('relation_type', sa.String(length=32), nullable=False, server_default='supports'),
        sa.Column('note', sa.String(length=512), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.ForeignKeyConstraint(['evidence_id'], ['evidence.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['vulnerability_id'], ['vulnerabilities.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_evidence_relations_vulnerability_id', 'evidence_relations', ['vulnerability_id'], unique=False)
    op.create_index('ix_evidence_relations_evidence_id', 'evidence_relations', ['evidence_id'], unique=False)

    # --- independent reviews ---
    op.create_table(
        'evidence_reviews',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('vulnerability_id', sa.Integer(), nullable=False),
        sa.Column('reviewer', sa.String(length=64), nullable=False, server_default='reviewer'),
        sa.Column('decision', sa.String(length=32), nullable=False, server_default='inconclusive'),
        sa.Column('reasoning', sa.Text(), nullable=False, server_default=''),
        sa.Column('supporting_evidence_ids', sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column('contradicting_evidence_ids', sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column('missing_evidence', sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column('recommendation', sa.Text(), nullable=False, server_default=''),
        sa.Column('reviewer_version', sa.String(length=16), nullable=False, server_default='1.1'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('(CURRENT_TIMESTAMP)'), nullable=False),
        sa.ForeignKeyConstraint(['vulnerability_id'], ['vulnerabilities.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_evidence_reviews_vulnerability_id', 'evidence_reviews', ['vulnerability_id'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_evidence_reviews_vulnerability_id', table_name='evidence_reviews')
    op.drop_table('evidence_reviews')
    op.drop_index('ix_evidence_relations_evidence_id', table_name='evidence_relations')
    op.drop_index('ix_evidence_relations_vulnerability_id', table_name='evidence_relations')
    op.drop_table('evidence_relations')
    with op.batch_alter_table('evidence') as batch:
        batch.drop_constraint('fk_evidence_supersedes', type_='foreignkey')
        batch.drop_column('supersedes_id')
        batch.drop_column('revision')
        batch.drop_column('observation')
        batch.drop_column('schema_version')
        batch.drop_column('evidence_class')
        batch.drop_column('evidence_level')
        batch.drop_column('content_hash')
        batch.drop_column('response_hash')
        batch.drop_column('request_hash')
