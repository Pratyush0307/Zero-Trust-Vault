"""Add wrapping_nonce key_version and encryption_version

Revision ID: 6443aac17f62
Revises: 0af4858340c8
Create Date: 2026-12-02 14:35:46.527013

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '6443aac17f62'
down_revision = '0af4858340c8'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('file_keys', schema=None) as batch_op:
        batch_op.add_column(sa.Column('wrapping_nonce', sa.LargeBinary(length=12), nullable=False))
        batch_op.add_column(sa.Column('key_version', sa.Integer(), nullable=False, server_default='1'))

    with op.batch_alter_table('files', schema=None) as batch_op:
        batch_op.add_column(sa.Column('encryption_version', sa.Integer(), nullable=False, server_default='1'))


def downgrade():
    with op.batch_alter_table('files', schema=None) as batch_op:
        batch_op.drop_column('encryption_version')

    with op.batch_alter_table('file_keys', schema=None) as batch_op:
        batch_op.drop_column('key_version')
        batch_op.drop_column('wrapping_nonce')
