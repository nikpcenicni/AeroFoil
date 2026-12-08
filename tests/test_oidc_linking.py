import datetime
import unittest
from unittest.mock import patch

from test_oidc_auth import ISSUER, OidcTestBase, _FakeClient, _FakeOAuthError, _IMPORT_ERROR

if _IMPORT_ERROR is None:
    from app import app_passwords
    from app import auth
    from app import oidc
    from app.db import db, User, AppPasswords, utc_now


class LinkingTestBase(OidcTestBase):
    def signed_in_client(self, user):
        client = self.flask_app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True
        return client

    def callback(self, client, fake):
        with patch('app.oidc.get_client', return_value=fake), \
                patch('authlib.integrations.base_client.OAuthError', _FakeOAuthError):
            return client.get('/login/oidc/callback?code=x&state=y')

    def post_json(self, client, url, data=None):
        return client.post(url, json=data or {})


class SelfLinkTests(LinkingTestBase):
    def setUp(self):
        super().setUp()
        self.admin = self.make_user('example-admin', admin=True)
        self.user = self.make_user('example-user')

    def start_link(self, client):
        with patch('app.oidc.get_client') as get_client:
            get_client.return_value.authorize_redirect.return_value = 'redirected'
            client.get('/login/oidc?intent=link')

    def test_link_attaches_identity_to_signed_in_user(self):
        client = self.signed_in_client(self.user)
        self.start_link(client)
        token = {'userinfo': {'iss': ISSUER, 'sub': 'subject-link', 'preferred_username': 'someone-else'}}
        response = self.callback(client, _FakeClient(token=token))
        self.assertIn('/profile?sso=linked', response.headers['Location'])
        user = db.session.get(User, self.user.id)
        self.assertEqual((user.oidc_issuer, user.oidc_subject), (ISSUER, 'subject-link'))
        self.assertEqual(user.auth_source, 'local')
        self.assertEqual(User.query.count(), 2)

    def test_link_refuses_identity_owned_by_another_user(self):
        self.make_user('example-owner', subject='subject-taken', auth_source='oidc')
        client = self.signed_in_client(self.user)
        self.start_link(client)
        token = {'userinfo': {'iss': ISSUER, 'sub': 'subject-taken'}}
        response = self.callback(client, _FakeClient(token=token))
        self.assertIn('/profile?sso_error=already_linked', response.headers['Location'])
        self.assertIsNone(db.session.get(User, self.user.id).oidc_subject)

    def test_cancelled_link_returns_to_profile(self):
        client = self.signed_in_client(self.user)
        self.start_link(client)
        response = self.callback(client, _FakeClient(error=_FakeOAuthError('access_denied')))
        self.assertIn('/profile?sso_error=cancelled', response.headers['Location'])

    def test_link_requires_signed_in_user(self):
        response = self.flask_app.test_client().get('/login/oidc?intent=link')
        self.assertIn('/login', response.headers['Location'])
        self.assertIn('next=', response.headers['Location'])

    def test_sso_login_records_last_sso_time(self):
        client = self.flask_app.test_client()
        with client.session_transaction() as sess:
            sess[oidc.SESSION_FLOW_KEY] = {'next': '/'}
        token = {'userinfo': {'iss': ISSUER, 'sub': 'subject-new', 'preferred_username': 'example-new'}}
        self.callback(client, _FakeClient(token=token))
        self.assertIsNotNone(User.query.filter_by(oidc_subject='subject-new').first().last_sso_login_at)


class AccountApiTests(LinkingTestBase):
    def setUp(self):
        super().setUp()
        self.admin = self.make_user('example-admin', admin=True)

    def test_sso_only_turns_off_password(self):
        user = self.make_user('example-user', subject='subject-1')
        response = self.post_json(self.signed_in_client(user), '/api/user/oidc/sso-only')
        self.assertTrue(response.get_json()['success'])
        refreshed = db.session.get(User, user.id)
        self.assertEqual(refreshed.auth_source, 'oidc')
        self.assertEqual(auth.authenticate_basic_credentials('example-user', 'example-pass')['reason'], 'local_disabled')

    def test_sso_only_requires_linked_account(self):
        user = self.make_user('example-user')
        response = self.post_json(self.signed_in_client(user), '/api/user/oidc/sso-only')
        self.assertEqual(response.status_code, 400)

    def test_last_local_admin_cannot_go_sso_only(self):
        self.admin.oidc_issuer = ISSUER
        self.admin.oidc_subject = 'subject-admin'
        db.session.commit()
        status = oidc.account_status(self.admin)
        self.assertFalse(status['can_sso_only'])
        self.assertIn('local password', status['sso_only_blocked_reason'])
        response = self.post_json(self.signed_in_client(self.admin), '/api/user/oidc/sso-only')
        self.assertEqual(response.status_code, 400)

    def test_user_can_unlink_while_password_works(self):
        user = self.make_user('example-user', subject='subject-1')
        response = self.post_json(self.signed_in_client(user), '/api/user/oidc/unlink')
        self.assertTrue(response.get_json()['success'])
        self.assertIsNone(db.session.get(User, user.id).oidc_subject)

    def test_sso_only_user_cannot_unlink_self(self):
        user = self.make_user('example-user', subject='subject-1', auth_source='oidc')
        response = self.post_json(self.signed_in_client(user), '/api/user/oidc/unlink')
        self.assertEqual(response.status_code, 400)

    def test_admin_unlink_of_sso_user_restores_local_account(self):
        user = self.make_user('example-user', subject='subject-1', auth_source='oidc')
        response = self.post_json(self.signed_in_client(self.admin), '/api/user/oidc/unlink', {'user_id': user.id})
        payload = response.get_json()
        self.assertTrue(payload['success'])
        self.assertTrue(payload['notes'])
        refreshed = db.session.get(User, user.id)
        self.assertEqual(refreshed.auth_source, 'local')
        self.assertIsNone(refreshed.oidc_subject)

    def test_non_admin_cannot_unlink_someone_else(self):
        other = self.make_user('example-other', subject='subject-2')
        user = self.make_user('example-user')
        response = self.post_json(self.signed_in_client(user), '/api/user/oidc/unlink', {'user_id': other.id})
        self.assertEqual(response.status_code, 403)

    def test_admin_link_by_subject(self):
        user = self.make_user('example-user')
        response = self.post_json(self.signed_in_client(self.admin), '/api/user/oidc/link-subject',
                                  {'user_id': user.id, 'subject': 'subject-9'})
        self.assertTrue(response.get_json()['success'])
        self.assertEqual(db.session.get(User, user.id).oidc_issuer, ISSUER)

        other = self.make_user('example-other')
        response = self.post_json(self.signed_in_client(self.admin), '/api/user/oidc/link-subject',
                                  {'user_id': other.id, 'subject': 'subject-9'})
        self.assertEqual(response.status_code, 409)

    def test_issuer_trailing_slash_is_ignored(self):
        user = self.make_user('example-user')
        self.post_json(self.signed_in_client(self.admin), '/api/user/oidc/link-subject',
                       {'user_id': user.id, 'subject': 'subject-slash'})
        found, error = oidc.resolve_user(oidc.get_config(), {'iss': ISSUER + '/', 'sub': 'subject-slash'})
        self.assertIsNone(error)
        self.assertEqual(found.id, user.id)

    def test_link_by_subject_is_admin_only(self):
        user = self.make_user('example-user')
        response = self.post_json(self.signed_in_client(user), '/api/user/oidc/link-subject',
                                  {'user_id': user.id, 'subject': 'subject-9'})
        self.assertNotEqual(response.status_code, 200)
        self.assertIsNone(db.session.get(User, user.id).oidc_subject)

    def test_users_api_reports_sso_fields(self):
        self.set_oidc(shop_groups=['example-shop'])
        self.make_user('example-linked', subject='subject-1')
        self.make_user('example-plain')
        with self.flask_app.test_request_context('/api/users'):
            users = {u['user']: u for u in auth.get_users.__wrapped__().get_json()}
        self.assertTrue(users['example-linked']['oidc_linked'])
        self.assertEqual(users['example-linked']['sso_managed_flags'], ['shop_access'])
        self.assertFalse(users['example-plain']['oidc_linked'])
        self.assertEqual(users['example-plain']['sso_managed_flags'], [])


class AppPasswordLifetimeTests(LinkingTestBase):
    def setUp(self):
        super().setUp()
        self.user = self.make_user('example-user')
        self.settings['security'] = {'app_password_max_days': 30}

    def test_create_requires_expiry_within_policy(self):
        _, _, _, errors = app_passwords.validate_create_request(self.user, 'Example Switch', ['shop'], None)
        self.assertTrue(any('30 days' in e for e in errors))
        _, _, _, errors = app_passwords.validate_create_request(self.user, 'Example Switch', ['shop'], 90)
        self.assertTrue(errors)
        _, _, expires_at, errors = app_passwords.validate_create_request(self.user, 'Example Switch', ['shop'], 30)
        self.assertEqual(errors, [])
        self.assertIsNotNone(expires_at)

    def test_policy_expires_older_credentials(self):
        row, secret = app_passwords.create_app_password(self.user, 'Example Switch', ['shop'])
        row.created_at = utc_now() - datetime.timedelta(days=31)
        db.session.commit()
        result = auth.authenticate_basic_credentials(row.login_name, secret)
        self.assertEqual(result['reason'], 'expired')
        self.assertEqual(app_passwords.serialize(row)['status'], 'expired')

    def test_no_policy_keeps_never_expiring_credentials(self):
        self.settings['security'] = {'app_password_max_days': 0}
        row, secret = app_passwords.create_app_password(self.user, 'Example Switch', ['shop'])
        row.created_at = utc_now() - datetime.timedelta(days=400)
        db.session.commit()
        self.assertTrue(auth.authenticate_basic_credentials(row.login_name, secret)['ok'])

    def test_settings_api_saves_lifetime(self):
        admin = self.make_user('example-admin', admin=True)
        with patch('app.settings.set_oidc_settings') as save_oidc, \
                patch('app.settings.set_security_settings') as save_security:
            response = self.signed_in_client(admin).post('/api/settings/oidc', json={'app_password_max_days': 90})
        self.assertTrue(response.get_json()['success'])
        save_security.assert_called_once_with({'app_password_max_days': 90})
        save_oidc.assert_called_once()

    def test_settings_api_rejects_negative_lifetime(self):
        admin = self.make_user('example-admin', admin=True)
        response = self.signed_in_client(admin).post('/api/settings/oidc', json={'app_password_max_days': -1})
        self.assertEqual(response.status_code, 400)


if __name__ == '__main__':
    unittest.main()
