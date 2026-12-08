"""Record the last single sign-on time per user.

Revision ID: c5e1a9b3d7f2
Revises: a7c3e9d1f4b2
"""

from alembic import op
import sqlalchemy as sa


revision = 'c5e1a9b3d7f2'
down_revision = 'a7c3e9d1f4b2'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('user') as batch_op:
        batch_op.add_column(sa.Column('last_sso_login_at', sa.DateTime(), nullable=True))


def downgrade():
    with op.batch_alter_table('user') as batch_op:
        batch_op.drop_column('last_sso_login_at')
