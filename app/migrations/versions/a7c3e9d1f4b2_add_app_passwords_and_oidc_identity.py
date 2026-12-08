"""Add app passwords and OIDC identity fields on users.

Revision ID: a7c3e9d1f4b2
Revises: d8e7f6a5b4c3
"""

from alembic import op
import sqlalchemy as sa


revision = 'a7c3e9d1f4b2'
down_revision = 'd8e7f6a5b4c3'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('user') as batch_op:
        batch_op.add_column(sa.Column('auth_source', sa.String(length=16), nullable=False, server_default='local'))
        batch_op.add_column(sa.Column('oidc_issuer', sa.String(length=512), nullable=True))
        batch_op.add_column(sa.Column('oidc_subject', sa.String(length=255), nullable=True))
        batch_op.create_unique_constraint('uq_user_oidc_identity', ['oidc_issuer', 'oidc_subject'])

    op.create_table(
        'app_passwords',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('user.id', ondelete='CASCADE'), nullable=False),
        sa.Column('label', sa.String(length=64), nullable=False),
        sa.Column('login_name', sa.String(length=100), nullable=False),
        sa.Column('secret_hash', sa.String(length=64), nullable=False),
        sa.Column('scopes', sa.String(length=64), nullable=False, server_default='shop'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('last_used_at', sa.DateTime(), nullable=True),
        sa.Column('last_used_ip', sa.String(length=64), nullable=True),
        sa.Column('expires_at', sa.DateTime(), nullable=True),
        sa.Column('revoked_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_app_passwords_user_id', 'app_passwords', ['user_id'])
    op.create_index('ix_app_passwords_login_name', 'app_passwords', ['login_name'], unique=True)


def downgrade():
    op.drop_index('ix_app_passwords_login_name', table_name='app_passwords')
    op.drop_index('ix_app_passwords_user_id', table_name='app_passwords')
    op.drop_table('app_passwords')
    with op.batch_alter_table('user') as batch_op:
        batch_op.drop_constraint('uq_user_oidc_identity', type_='unique')
        batch_op.drop_column('oidc_subject')
        batch_op.drop_column('oidc_issuer')
        batch_op.drop_column('auth_source')
