"""V1.3 Research Intelligence & Attack Surface Graph.

- scan_policies: probe governance columns (exclusions, budget, risk_gate)
- graph_nodes / graph_edges: attack surface graph
- research_coverage: endpoint x plugin coverage matrix

Revision ID: a1b2c3d4e5f6
Revises: f1a2b3c4d5e6
Create Date: 2026-12-08 00:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'a1b2c3d4e5f6'
down_revision: Union[str, None] = 'f1a2b3c4d5e6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('scan_policies', sa.Column('exclusions', sa.JSON(), nullable=False, server_default='[]'))
    op.add_column('scan_policies', sa.Column('budget', sa.JSON(), nullable=False, server_default='{}'))
    op.add_column('scan_policies', sa.Column('risk_gate', sa.JSON(), nullable=False, server_default='{}'))

    op.create_table(
        'graph_nodes',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('project_id', sa.Integer(), sa.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False),
        sa.Column('node_type', sa.String(length=32), nullable=False),
        sa.Column('label', sa.String(length=512), nullable=False),
        sa.Column('ref_id', sa.Integer(), nullable=True),
        sa.Column('attributes', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_graph_nodes_project_id', 'graph_nodes', ['project_id'])
    op.create_index('ix_graph_nodes_project_type', 'graph_nodes', ['project_id', 'node_type'])

    op.create_table(
        'graph_edges',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('project_id', sa.Integer(), sa.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False),
        sa.Column('source_node_id', sa.Integer(), sa.ForeignKey('graph_nodes.id', ondelete='CASCADE'), nullable=False),
        sa.Column('target_node_id', sa.Integer(), sa.ForeignKey('graph_nodes.id', ondelete='CASCADE'), nullable=False),
        sa.Column('edge_type', sa.String(length=32), nullable=False),
        sa.Column('attributes', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_graph_edges_project_id', 'graph_edges', ['project_id'])
    op.create_index('ix_graph_edges_source', 'graph_edges', ['source_node_id'])
    op.create_index('ix_graph_edges_target', 'graph_edges', ['target_node_id'])

    op.create_table(
        'research_coverage',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('project_id', sa.Integer(), sa.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False),
        sa.Column('scan_task_id', sa.Integer(), sa.ForeignKey('scan_tasks.id', ondelete='CASCADE'), nullable=True),
        sa.Column('endpoint_id', sa.Integer(), sa.ForeignKey('endpoints.id', ondelete='CASCADE'), nullable=True),
        sa.Column('plugin_id', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('outcome', sa.String(length=32), nullable=False),
        sa.Column('finding_count', sa.Integer(), nullable=False),
        sa.Column('result_summary', sa.JSON(), nullable=False),
        sa.Column('round_number', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_research_coverage_project_id', 'research_coverage', ['project_id'])
    op.create_index('ix_research_coverage_endpoint', 'research_coverage', ['endpoint_id'])
    op.create_index('ix_research_coverage_plugin', 'research_coverage', ['plugin_id'])


def downgrade() -> None:
    op.drop_table('research_coverage')
    op.drop_table('graph_edges')
    op.drop_table('graph_nodes')
    op.drop_column('scan_policies', 'risk_gate')
    op.drop_column('scan_policies', 'budget')
    op.drop_column('scan_policies', 'exclusions')
