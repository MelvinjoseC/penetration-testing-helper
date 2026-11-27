"""Add tags, cvss vectors, webhooks, and scan scheduling

Revision ID: c1f930e7829a
Revises: a8c2f10d4b99
Create Date: 2026-11-20 10:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'c1f930e7829a'
down_revision: Union[str, None] = 'a8c2f10d4b99'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    # 1. Add tags column to engagements
    op.add_column('engagements', sa.Column('tags', sa.JSON(), nullable=True))

    # 2. Add cvss_vector column to findings
    op.add_column('findings', sa.Column('cvss_vector', sa.String(length=100), nullable=True))

    # 3. Add scheduled_at and cron_expression columns to scans
    op.add_column('scans', sa.Column('scheduled_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('scans', sa.Column('cron_expression', sa.String(length=100), nullable=True))

    # 4. Create webhook_subscriptions table
    op.create_table(
        'webhook_subscriptions',
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('organization_id', sa.UUID(), nullable=False),
        sa.Column('url', sa.String(length=2048), nullable=False),
        sa.Column('secret', sa.String(length=255), nullable=False),
        sa.Column('events', sa.JSON(), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.text('true')),
        sa.Column('description', sa.String(length=500), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_webhook_subscriptions_organization_id', 'webhook_subscriptions', ['organization_id'], unique=False)

def downgrade() -> None:
    op.drop_index('ix_webhook_subscriptions_organization_id', table_name='webhook_subscriptions')
    op.drop_table('webhook_subscriptions')
    op.drop_column('scans', 'cron_expression')
    op.drop_column('scans', 'scheduled_at')
    op.drop_column('findings', 'cvss_vector')
    op.drop_column('engagements', 'tags')
