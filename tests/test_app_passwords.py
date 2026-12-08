import base64
import datetime
import unittest
from types import SimpleNamespace
from unittest.mock import patch


_IMPORT_ERROR = None
try:
    from flask import Flask
    from werkzeug.security import generate_password_hash

    from app import auth
    from app import app_passwords
    from app.db import db, User, AppPasswords, utc_now
except ModuleNotFoundError as exc:
    _IMPORT_ERROR = exc


def _basic_header(username, password):
    token = base64.b64encode(f'{username}:{password}'.encode('utf-8')).decode('ascii')
    return {'Authorization': f'Basic {token}'}


class AppPasswordTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if _IMPORT_ERROR is not None:
            raise unittest.SkipTest(f'Missing dependency for app password tests: {_IMPORT_ERROR}')
        cls.flask_app = Flask('app-password-tests')
        cls.flask_app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite://'
        cls.flask_app.config['TESTING'] = True
        db.init_app(cls.flask_app)

    def setUp(self):
        self.ctx = self.flask_app.app_context()
        self.ctx.push()
        db.create_all()
        auth._auth_failed_attempts.clear()
        auth._auth_ip_lockouts.clear()
        auth._auth_failure_burst.clear()
        self.settings = {'security': {'auth_ip_lockout_threshold': 2}}
        self.patches = [
            patch('app.auth.load_settings', side_effect=lambda: self.settings),
            patch('app.auth._log_login_event'),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def make_user(self, name='example-user', password='local-secret', shop=True, backup=True,
                  admin=False, frozen=False, auth_source='local'):
        user = User(
            user=name,
            password=generate_password_hash(password, method='scrypt'),
            admin_access=admin,
            shop_access=shop,
            backup_access=backup,
            cheat_access=True,
            frozen=frozen,
            auth_source=auth_source,
        )
        db.session.add(user)
        db.session.commit()
        return user

    def make_app_password(self, user, scopes=('shop',), label='Example Switch', expires_at=None):
        row, secret = app_passwords.create_app_password(user, label, list(scopes), expires_at=expires_at)
        return row, secret


class SecretFormatTests(AppPasswordTestBase):
    def test_generated_secret_is_grouped_and_uses_unambiguous_alphabet(self):
        secret = app_passwords.generate_secret()
        groups = secret.split('-')
        self.assertEqual(len(groups), 5)
        self.assertTrue(all(len(group) == 4 for group in groups))
        self.assertTrue(set(secret.replace('-', '')) <= set(app_passwords.SECRET_ALPHABET))

    def test_hash_accepts_secret_without_dashes_and_in_lowercase(self):
        secret = 'ABCD-EFGH-JKMN-PQRS-TUVW'
        self.assertEqual(app_passwords.hash_secret(secret), app_passwords.hash_secret('abcdefghjkmnpqrstuvw'))

    def test_only_hash_is_stored(self):
        user = self.make_user()
        row, secret = self.make_app_password(user)
        self.assertNotIn(secret, row.secret_hash)
        self.assertEqual(row.secret_hash, app_passwords.hash_secret(secret))

    def test_login_name_is_derived_from_username_and_label(self):
        user = self.make_user()
        row, _ = self.make_app_password(user, label='Living Room!')
        self.assertRegex(row.login_name, r'^example-user-living-room-[a-z0-9]{4}$')

    def test_login_name_skips_names_used_by_existing_users(self):
        user = self.make_user()
        self.make_user(name='example-user-device-aaaa')
        choices = iter(['a'] * 4 + ['b'] * 4)
        with patch('app.app_passwords.secrets.choice', side_effect=lambda _alphabet: next(choices)):
            login_name = app_passwords.generate_login_name(user.user, '')
        self.assertEqual(login_name, 'example-user-device-bbbb')


class CredentialCheckTests(AppPasswordTestBase):
    def test_valid_app_password_authenticates_as_owner(self):
        user = self.make_user()
        row, secret = self.make_app_password(user)
        result = auth.authenticate_basic_credentials(row.login_name, secret, required_scope='shop')
        self.assertTrue(result['ok'])
        self.assertEqual(result['user'].id, user.id)
        self.assertEqual(result['credential'].id, row.id)

    def test_wrong_secret_is_rejected(self):
        user = self.make_user()
        row, _ = self.make_app_password(user)
        result = auth.authenticate_basic_credentials(row.login_name, 'AAAA-AAAA-AAAA-AAAA-AAAA')
        self.assertFalse(result['ok'])
        self.assertEqual(result['reason'], 'bad_password')
        self.assertEqual(result['status'], 401)

    def test_scope_is_enforced(self):
        user = self.make_user()
        row, secret = self.make_app_password(user, scopes=('backup',))
        result = auth.authenticate_basic_credentials(row.login_name, secret, required_scope='shop')
        self.assertFalse(result['ok'])
        self.assertEqual(result['reason'], 'scope')
        self.assertEqual(result['status'], 403)

    def test_revoked_credential_is_rejected(self):
        user = self.make_user()
        row, secret = self.make_app_password(user)
        app_passwords.revoke_app_password(row)
        result = auth.authenticate_basic_credentials(row.login_name, secret)
        self.assertEqual(result['reason'], 'revoked')

    def test_expired_credential_is_rejected(self):
        user = self.make_user()
        row, secret = self.make_app_password(user, expires_at=utc_now() - datetime.timedelta(minutes=1))
        result = auth.authenticate_basic_credentials(row.login_name, secret)
        self.assertEqual(result['reason'], 'expired')

    def test_frozen_owner_is_rejected(self):
        user = self.make_user()
        row, secret = self.make_app_password(user)
        user.frozen = True
        user.frozen_message = 'Frozen by admin.'
        db.session.commit()
        result = auth.authenticate_basic_credentials(row.login_name, secret)
        self.assertEqual(result['reason'], 'frozen')
        self.assertEqual(result['error'], 'Frozen by admin.')

    def test_removing_shop_access_blocks_existing_app_passwords(self):
        user = self.make_user()
        row, secret = self.make_app_password(user)
        user.shop_access = False
        db.session.commit()
        result = auth.authenticate_basic_credentials(row.login_name, secret)
        self.assertEqual(result['reason'], 'no_access')

    def test_local_password_still_works_for_local_users(self):
        self.make_user(password='local-secret')
        result = auth.authenticate_basic_credentials('example-user', 'local-secret')
        self.assertTrue(result['ok'])
        self.assertIsNone(result['credential'])

    def test_local_password_is_rejected_for_sso_accounts(self):
        self.make_user(password='local-secret', auth_source='oidc')
        result = auth.authenticate_basic_credentials('example-user', 'local-secret')
        self.assertFalse(result['ok'])
        self.assertEqual(result['reason'], 'local_disabled')

    def test_unknown_user_is_rejected(self):
        result = auth.authenticate_basic_credentials('missing-user', 'whatever')
        self.assertEqual(result['reason'], 'unknown_user')

    def test_admin_owner_is_reported_as_admin(self):
        user = self.make_user(admin=True)
        row, secret = self.make_app_password(user)
        result = auth.authenticate_basic_credentials(row.login_name, secret)
        self.assertTrue(result['is_admin'])


class BasicRequestTests(AppPasswordTestBase):
    def request_ctx(self, username, password, remote='203.0.113.10'):
        return self.flask_app.test_request_context(
            '/',
            headers=_basic_header(username, password),
            environ_base={'REMOTE_ADDR': remote},
        )

    def test_basic_auth_accepts_app_password_and_records_use(self):
        user = self.make_user()
        row, secret = self.make_app_password(user)
        with self.request_ctx(row.login_name, secret):
            from flask import request
            success, error, is_admin = auth.basic_auth(request)
        self.assertTrue(success)
        self.assertEqual(error, '')
        self.assertFalse(is_admin)
        db.session.refresh(row)
        self.assertIsNotNone(row.last_used_at)
        self.assertEqual(row.last_used_ip, '203.0.113.10')

    def test_bad_secret_counts_toward_ip_lockout(self):
        user = self.make_user()
        row, _ = self.make_app_password(user)
        for attempt in ('AAAA-AAAA-AAAA-AAAA-AAAA', 'BBBB-BBBB-BBBB-BBBB-BBBB'):
            with self.request_ctx(row.login_name, attempt):
                from flask import request
                auth.authenticate_basic_request(request)
        self.assertIn('203.0.113.10', auth._auth_ip_lockouts)

    def test_revoked_credential_does_not_count_toward_lockout(self):
        user = self.make_user()
        row, secret = self.make_app_password(user)
        app_passwords.revoke_app_password(row)
        for _ in range(3):
            with self.request_ctx(row.login_name, secret):
                from flask import request
                result = auth.authenticate_basic_request(request)
            self.assertEqual(result['reason'], 'revoked')
            auth._auth_failure_burst.clear()
        self.assertNotIn('203.0.113.10', auth._auth_ip_lockouts)

    def test_verified_identity_is_the_app_password_owner(self):
        user = self.make_user()
        row, secret = self.make_app_password(user)
        with self.request_ctx(row.login_name, secret):
            from flask import request
            auth.basic_auth(request)
            self.assertEqual(auth.verified_basic_auth_user().user, 'example-user')

    def test_unverified_username_is_not_an_identity(self):
        self.make_user()
        with self.request_ctx('example-user', 'wrong-password'):
            from flask import request
            success, error, _ = auth.basic_auth(request)
            self.assertFalse(success)
            self.assertEqual(error, 'Invalid username or password.')
            self.assertIsNone(auth.verified_basic_auth_user())

    def test_unknown_user_gets_the_same_message(self):
        with self.request_ctx('missing-user', 'whatever'):
            from flask import request
            _, error, _ = auth.basic_auth(request)
        self.assertEqual(error, 'Invalid username or password.')


class RecordUseTests(AppPasswordTestBase):
    def test_last_used_is_written_at_most_once_per_minute_from_same_ip(self):
        user = self.make_user()
        row, _ = self.make_app_password(user)
        now = utc_now()
        self.assertTrue(app_passwords.record_use(row, '198.51.100.1', now=now))
        self.assertFalse(app_passwords.record_use(row, '198.51.100.1', now=now + datetime.timedelta(seconds=30)))
        self.assertTrue(app_passwords.record_use(row, '198.51.100.2', now=now + datetime.timedelta(seconds=31)))
        self.assertTrue(app_passwords.record_use(row, '198.51.100.2', now=now + datetime.timedelta(seconds=120)))

    def test_revoked_rows_are_purged_after_retention(self):
        user = self.make_user()
        old_row, _ = self.make_app_password(user, label='Old')
        new_row, _ = self.make_app_password(user, label='New')
        old_row.revoked_at = utc_now() - datetime.timedelta(days=app_passwords.REVOKED_RETENTION_DAYS + 1)
        new_row.revoked_at = utc_now()
        db.session.commit()
        self.assertEqual(app_passwords.purge_revoked(), 1)
        remaining = [row.id for row in AppPasswords.query.all()]
        self.assertEqual(remaining, [new_row.id])


class AppPasswordApiTests(AppPasswordTestBase):
    def as_user(self, user):
        return patch('app.auth.current_user', SimpleNamespace(
            is_authenticated=True,
            id=user.id,
            user=user.user,
            is_admin=bool(user.admin_access),
        ))

    def test_create_returns_secret_once_and_list_omits_it(self):
        user = self.make_user()
        with self.flask_app.test_request_context('/api/user/app-passwords', method='POST', json={
            'label': 'Example Switch', 'scopes': ['shop', 'backup'], 'expires_in_days': 30,
        }), self.as_user(user):
            response = auth.create_app_password_api.__wrapped__()
        payload = response.get_json()
        self.assertTrue(payload['success'])
        created = payload['app_password']
        self.assertIn('secret', created)
        self.assertEqual(created['scopes'], ['shop', 'backup'])
        self.assertIsNotNone(created['expires_at'])

        with self.flask_app.test_request_context('/api/user/app-passwords'), self.as_user(user):
            listed = auth.list_app_passwords.__wrapped__().get_json()
        self.assertEqual(len(listed['app_passwords']), 1)
        self.assertNotIn('secret', listed['app_passwords'][0])

    def test_create_rejects_scope_the_user_does_not_hold(self):
        user = self.make_user(backup=False)
        with self.flask_app.test_request_context('/api/user/app-passwords', method='POST', json={
            'label': 'Example Switch', 'scopes': ['backup'],
        }), self.as_user(user):
            response, status = auth.create_app_password_api.__wrapped__()
        self.assertEqual(status, 400)
        self.assertFalse(response.get_json()['success'])
        self.assertEqual(AppPasswords.query.count(), 0)

    def test_create_requires_label(self):
        user = self.make_user()
        with self.flask_app.test_request_context('/api/user/app-passwords', method='POST', json={
            'label': '  ', 'scopes': ['shop'],
        }), self.as_user(user):
            _, status = auth.create_app_password_api.__wrapped__()
        self.assertEqual(status, 400)

    def test_non_admin_cannot_list_or_revoke_another_users_credentials(self):
        owner = self.make_user()
        other = self.make_user(name='example-other')
        row, _ = self.make_app_password(owner)

        with self.flask_app.test_request_context(f'/api/user/app-passwords?user_id={owner.id}'), self.as_user(other):
            _, status = auth.list_app_passwords.__wrapped__()
        self.assertEqual(status, 403)

        with self.flask_app.test_request_context(f'/api/user/app-passwords/{row.id}', method='DELETE'), self.as_user(other):
            _, status = auth.revoke_app_password_api.__wrapped__(row.id)
        self.assertEqual(status, 404)
        db.session.refresh(row)
        self.assertIsNone(row.revoked_at)

    def test_admin_can_list_and_revoke_another_users_credentials(self):
        owner = self.make_user()
        admin = self.make_user(name='example-admin', admin=True)
        row, _ = self.make_app_password(owner)

        with self.flask_app.test_request_context(f'/api/user/app-passwords?user_id={owner.id}'), self.as_user(admin):
            listed = auth.list_app_passwords.__wrapped__().get_json()
        self.assertEqual([item['id'] for item in listed['app_passwords']], [row.id])

        with self.flask_app.test_request_context(f'/api/user/app-passwords/{row.id}', method='DELETE'), self.as_user(admin):
            payload = auth.revoke_app_password_api.__wrapped__(row.id).get_json()
        self.assertTrue(payload['success'])
        self.assertEqual(payload['app_password']['status'], 'revoked')

    def test_username_collision_with_login_name_is_detected(self):
        owner = self.make_user()
        row, _ = self.make_app_password(owner)
        self.assertTrue(app_passwords.is_app_password_login_name(row.login_name))
        self.assertFalse(app_passwords.is_app_password_login_name('example-user'))


if __name__ == '__main__':
    unittest.main()
