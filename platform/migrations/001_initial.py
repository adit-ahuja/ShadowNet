"""Initial schema

Revision ID: 001
Revises: 
Create Date: 2025-01-01
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'targets',
        sa.Column('id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('url', sa.String(2048), nullable=False),
        sa.Column('name', sa.String(255), nullable=True),
        sa.Column('github_repo', sa.String(512), nullable=True),
        sa.Column('github_branch', sa.String(255), nullable=True),
        sa.Column('schedule_enabled', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('schedule_cron', sa.String(64), nullable=True),
        sa.Column('fail_on_severity', sa.String(16), nullable=False, server_default='high'),
        sa.Column('created_at', sa.DateTime(), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('url'),
    )

    op.create_table(
        'scans',
        sa.Column('id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('target_id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('status', sa.String(16), nullable=False, server_default='pending'),
        sa.Column('triggered_by', sa.String(64), nullable=True),
        sa.Column('triggered_by_finding_id', postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column('scope_endpoint', sa.String(2048), nullable=True),
        sa.Column('scope_modules', postgresql.JSON(), nullable=True),
        sa.Column('scope_payload_hint', sa.Text(), nullable=True),
        sa.Column('container_id', sa.String(128), nullable=True),
        sa.Column('sandbox_network', sa.String(128), nullable=True),
        sa.Column('duration_seconds', sa.Integer(), nullable=True),
        sa.Column('http_requests_fired', sa.Integer(), nullable=True),
        sa.Column('modules_run', postgresql.JSON(), nullable=True),
        sa.Column('cpu_seconds', sa.Float(), nullable=True),
        sa.Column('memory_peak_mb', sa.Float(), nullable=True),
        sa.Column('git_commit_sha', sa.String(64), nullable=True),
        sa.Column('git_branch', sa.String(255), nullable=True),
        sa.Column('ci_run_id', sa.String(128), nullable=True),
        sa.Column('started_at', sa.DateTime(), nullable=True),
        sa.Column('completed_at', sa.DateTime(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False, server_default=sa.func.now()),
        sa.Column('error_message', sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_scans_target_created', 'scans', ['target_id', 'created_at'])
    op.create_index('ix_scans_status', 'scans', ['status'])

    op.create_table(
        'findings',
        sa.Column('id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('scan_id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('vuln_type', sa.String(32), nullable=False),
        sa.Column('title', sa.String(512), nullable=False),
        sa.Column('endpoint', sa.String(2048), nullable=False),
        sa.Column('http_method', sa.String(16), nullable=True),
        sa.Column('parameter', sa.String(512), nullable=True),
        sa.Column('payload', sa.Text(), nullable=True),
        sa.Column('evidence', sa.Text(), nullable=True),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('suggested_fix', sa.Text(), nullable=True),
        sa.Column('confidence', sa.Float(), nullable=False, server_default='1.0'),
        sa.Column('cvss_vector', sa.String(128), nullable=True),
        sa.Column('cvss_score', sa.Float(), nullable=True),
        sa.Column('severity', sa.String(16), nullable=True),
        sa.Column('status', sa.String(32), nullable=False, server_default='new'),
        sa.Column('fingerprint', sa.String(64), nullable=True),
        sa.Column('first_seen_at', sa.DateTime(), nullable=False, server_default=sa.func.now()),
        sa.Column('last_seen_at', sa.DateTime(), nullable=False, server_default=sa.func.now()),
        sa.Column('recurrence_count', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('fixed_at', sa.DateTime(), nullable=True),
        sa.Column('fix_pr_url', sa.String(1024), nullable=True),
        sa.Column('fix_pr_number', sa.Integer(), nullable=True),
        sa.Column('fix_branch', sa.String(255), nullable=True),
        sa.Column('last_rescan_id', postgresql.UUID(as_uuid=True), nullable=True),
        sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_findings_fingerprint', 'findings', ['fingerprint'])
    op.create_index('ix_findings_status', 'findings', ['status'])
    op.create_index('ix_findings_severity', 'findings', ['severity'])
    op.create_index('ix_findings_scan_id', 'findings', ['scan_id'])

    op.create_table(
        'reports',
        sa.Column('id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('scan_id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('markdown_path', sa.String(1024), nullable=True),
        sa.Column('pdf_path', sa.String(1024), nullable=True),
        sa.Column('summary', postgresql.JSON(), nullable=True),
        sa.Column('generated_at', sa.DateTime(), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('scan_id'),
    )

    op.create_table(
        'webhook_subscriptions',
        sa.Column('id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('target_id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('url', sa.String(2048), nullable=False),
        sa.Column('provider', sa.String(32), nullable=False),
        sa.Column('min_severity', sa.String(16), nullable=False, server_default='high'),
        sa.Column('secret', sa.String(256), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('target_id', 'url', name='uq_webhook_target_url'),
    )

    op.create_table(
        'scan_schedules',
        sa.Column('id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('target_id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('cron_expr', sa.String(64), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('last_run_at', sa.DateTime(), nullable=True),
        sa.Column('next_run_at', sa.DateTime(), nullable=True),
        sa.Column('last_scan_id', postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('target_id'),
    )


def downgrade() -> None:
    op.drop_table('scan_schedules')
    op.drop_table('webhook_subscriptions')
    op.drop_table('reports')
    op.drop_index('ix_findings_scan_id', 'findings')
    op.drop_index('ix_findings_severity', 'findings')
    op.drop_index('ix_findings_status', 'findings')
    op.drop_index('ix_findings_fingerprint', 'findings')
    op.drop_table('findings')
    op.drop_index('ix_scans_status', 'scans')
    op.drop_index('ix_scans_target_created', 'scans')
    op.drop_table('scans')
    op.drop_table('targets')
