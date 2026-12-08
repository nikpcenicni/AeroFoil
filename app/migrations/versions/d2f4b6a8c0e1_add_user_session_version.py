"""Add a per-user session version so credential changes revoke sessions.

Revision ID: d2f4b6a8c0e1
Revises: c5e1a9b3d7f2
"""

from alembic import op
import sqlalchemy as sa


revision = 'd2f4b6a8c0e1'
down_revision = 'c5e1a9b3d7f2'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('user') as batch_op:
        batch_op.add_column(sa.Column('session_version', sa.Integer(), nullable=False, server_default='0'))


def downgrade():
    with op.batch_alter_table('user') as batch_op:
        batch_op.drop_column('session_version')
