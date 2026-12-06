"""V1.2 Deep Research: endpoints, research_plans, reproduction_packages, finding_status.

Revision ID: f1a2b3c4d5e6
Revises: c1d2e3f4a5b6
Create Date: 2026-12-06 00:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'f1a2b3c4d5e6'
down_revision: Union[str, None] = 'c1d2e3f4a5b6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('vulnerabilities', sa.Column('finding_status', sa.String(length=32), nullable=False, server_default='inconclusive'))

    op.create_table(
        'endpoints',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('project_id', sa.Integer(), sa.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False),
        sa.Column('scan_task_id', sa.Integer(), sa.ForeignKey('scan_tasks.id', ondelete='SET NULL'), nullable=True),
        sa.Column('asset_id', sa.Integer(), sa.ForeignKey('assets.id', ondelete='SET NULL'), nullable=True),
        sa.Column('method', sa.String(length=16), nullable=False),
        sa.Column('url', sa.String(length=1024), nullable=False),
        sa.Column('path', sa.String(length=512), nullable=False),
        sa.Column('query', sa.String(length=1024), nullable=False),
        sa.Column('params', sa.JSON(), nullable=False),
        sa.Column('source', sa.String(length=64), nullable=False),
        sa.Column('auth_context', sa.String(length=64), nullable=False),
        sa.Column('in_scope', sa.Boolean(), nullable=False),
        sa.Column('exploration_status', sa.String(length=32), nullable=False),
        sa.Column('dedup_key', sa.String(length=64), nullable=False),
        sa.Column('evidence_ids', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_endpoints_project_status', 'endpoints', ['project_id', 'exploration_status'])
    op.create_index('ix_endpoints_project_id', 'endpoints', ['project_id'])
    op.create_index('ix_endpoints_dedup', 'endpoints', ['project_id', 'dedup_key'], unique=True)

    op.create_table(
        'research_plans',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('project_id', sa.Integer(), sa.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False),
        sa.Column('scan_task_id', sa.Integer(), sa.ForeignKey('scan_tasks.id', ondelete='CASCADE'), nullable=True),
        sa.Column('round_number', sa.Integer(), nullable=False),
        sa.Column('mode', sa.String(length=32), nullable=False),
        sa.Column('strategy_ids', sa.JSON(), nullable=False),
        sa.Column('endpoint_ids', sa.JSON(), nullable=False),
        sa.Column('detection_tasks', sa.JSON(), nullable=False),
        sa.Column('verification_tasks', sa.JSON(), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('reasoning', sa.Text(), nullable=False),
        sa.Column('result', sa.JSON(), nullable=False),
        sa.Column('stop_reasons', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_research_plans_project_id', 'research_plans', ['project_id'])
    op.create_index('ix_research_plans_task', 'research_plans', ['scan_task_id'])

    op.create_table(
        'reproduction_packages',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('vulnerability_id', sa.Integer(), sa.ForeignKey('vulnerabilities.id', ondelete='CASCADE'), nullable=False),
        sa.Column('project_id', sa.Integer(), sa.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('title', sa.String(length=512), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('prerequisites', sa.Text(), nullable=False),
        sa.Column('reproduction_steps', sa.JSON(), nullable=False),
        sa.Column('sanitized_request', sa.JSON(), nullable=False),
        sa.Column('sanitized_response', sa.JSON(), nullable=False),
        sa.Column('expected_behavior', sa.Text(), nullable=False),
        sa.Column('observed_behavior', sa.Text(), nullable=False),
        sa.Column('validation_criteria', sa.JSON(), nullable=False),
        sa.Column('evidence_ids', sa.JSON(), nullable=False),
        sa.Column('execution_ids', sa.JSON(), nullable=False),
        sa.Column('verification_result', sa.String(length=32), nullable=False),
        sa.Column('integrity_hash', sa.String(length=64), nullable=False),
        sa.Column('limitations', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_repro_packages_vuln', 'reproduction_packages', ['vulnerability_id'])
    op.create_index('ix_repro_packages_project', 'reproduction_packages', ['project_id'])


def downgrade() -> None:
    op.drop_table('reproduction_packages')
    op.drop_table('research_plans')
    op.drop_table('endpoints')
    op.drop_column('vulnerabilities', 'finding_status')
