"""Add audit sequence_number chain_version and audit_checkpoints

Revision ID: 99ee2e50ce67
Revises: 6443aac17f62
Create Date: 2026-12-02 15:27:29.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '99ee2e50ce67'
down_revision = '6443aac17f62'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'audit_checkpoints',
        sa.Column('id', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), autoincrement=True, nullable=False),
        sa.Column('sequence_number', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), nullable=False),
        sa.Column('last_event_hash', sa.String(length=64), nullable=False),
        sa.Column('checkpoint_version', sa.String(length=16), server_default='1', nullable=False),
        sa.Column('signature', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('audit_checkpoints', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_audit_checkpoints_created_at'), ['created_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_audit_checkpoints_sequence_number'), ['sequence_number'], unique=False)

    with op.batch_alter_table('audit_logs', schema=None) as batch_op:
        batch_op.add_column(sa.Column('sequence_number', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), nullable=True))
        batch_op.add_column(sa.Column('chain_version', sa.String(length=16), server_default='1', nullable=False))
        batch_op.create_index(batch_op.f('ix_audit_logs_sequence_number'), ['sequence_number'], unique=True)


def downgrade():
    with op.batch_alter_table('audit_logs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_audit_logs_sequence_number'))
        batch_op.drop_column('chain_version')
        batch_op.drop_column('sequence_number')

    with op.batch_alter_table('audit_checkpoints', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_audit_checkpoints_sequence_number'))
        batch_op.drop_index(batch_op.f('ix_audit_checkpoints_created_at'))

    op.drop_table('audit_checkpoints')
