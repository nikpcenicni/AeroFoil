import unittest

from test_oidc_auth import OidcTestBase, _IMPORT_ERROR

if _IMPORT_ERROR is None:
    from app import auth


class LoginRedirectTests(OidcTestBase):
    def setUp(self):
        super().setUp()
        self.make_user('example-admin', admin=True)

    def test_login_post_ignores_external_next(self):
        client = self.flask_app.test_client()
        for target in ('https://evil.example/phish', '//evil.example', '/\\evil.example'):
            with self.subTest(target=target):
                response = client.post('/login', data={'user': 'example-admin', 'password': 'example-pass', 'next': target})
                self.assertEqual(response.headers['Location'], '/')
                client.get('/logout')

    def test_login_post_keeps_local_next(self):
        response = self.flask_app.test_client().post(
            '/login', data={'user': 'example-admin', 'password': 'example-pass', 'next': '/settings#authentication'})
        self.assertEqual(response.headers['Location'], '/settings#authentication')

    def test_signed_in_login_page_ignores_external_next(self):
        client = self.flask_app.test_client()
        client.post('/login', data={'user': 'example-admin', 'password': 'example-pass'})
        response = client.get('/login?next=https://evil.example/')
        self.assertEqual(response.headers['Location'], '/')

    def test_safe_next_url(self):
        self.assertEqual(auth.safe_next_url('/profile'), '/profile')
        self.assertEqual(auth.safe_next_url('https://evil.example'), '/')
        self.assertEqual(auth.safe_next_url(''), '/')


class SessionRevocationTests(OidcTestBase):
    def setUp(self):
        super().setUp()
        self.admin = self.make_user('example-admin', admin=True)
        self.user = self.make_user('example-user')

    def signed_in(self, username='example-user', password='example-pass'):
        client = self.flask_app.test_client()
        client.post('/login', data={'user': username, 'password': password})
        return client

    def is_signed_in(self, client):
        # The fixture shares one app context across requests; drop Flask-Login's
        # per-context user cache so each request loads the user like production does.
        from flask import g
        g.pop('_login_user', None)
        return client.get('/profile').status_code == 200

    def test_existing_plain_id_sessions_stay_valid(self):
        client = self.flask_app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(self.user.id)
            sess['_fresh'] = True
        self.assertTrue(self.is_signed_in(client))

    def test_password_change_signs_out_other_sessions_but_not_this_one(self):
        other_device = self.signed_in()
        this_device = self.signed_in()
        response = this_device.patch('/api/user/password', json={
            'current_password': 'example-pass', 'password': 'new-example-pass'})
        self.assertTrue(response.get_json()['success'])
        self.assertTrue(self.is_signed_in(this_device))
        self.assertFalse(self.is_signed_in(other_device))

    def test_remember_cookie_is_revoked_by_password_change(self):
        remembered = self.flask_app.test_client()
        remembered.post('/login', data={'user': 'example-user', 'password': 'example-pass', 'remember': 'on'})
        with remembered.session_transaction() as sess:
            sess.clear()
        self.assertTrue(self.is_signed_in(remembered))
        admin = self.signed_in('example-admin')
        admin.patch('/api/user/password', json={'user_id': self.user.id, 'password': 'reset-example-pass'})
        with remembered.session_transaction() as sess:
            sess.clear()
        self.assertFalse(self.is_signed_in(remembered))

    def test_freezing_revokes_sessions(self):
        client = self.signed_in()
        admin = self.signed_in('example-admin')
        admin.patch('/api/user/freeze', json={'user_id': self.user.id, 'frozen': True, 'message': ''})
        self.assertFalse(self.is_signed_in(client))

    def test_unchanged_env_password_keeps_sessions(self):
        client = self.signed_in()
        auth.create_or_update_user('example-user', 'example-pass', shop_access=True)
        self.assertTrue(self.is_signed_in(client))


class PasswordPolicyTests(OidcTestBase):
    def setUp(self):
        super().setUp()
        self.make_user('example-admin', admin=True)

    def test_signup_rejects_short_password(self):
        client = self.flask_app.test_client()
        client.post('/login', data={'user': 'example-admin', 'password': 'example-pass'})
        response = client.post('/api/user/signup', json={
            'user': 'example-new', 'password': 'short', 'admin_access': False,
            'shop_access': True, 'backup_access': False})
        self.assertEqual(response.status_code, 400)
        self.assertIn('at least 8', response.get_json()['errors'][0])

    def test_password_change_rejects_short_password(self):
        client = self.flask_app.test_client()
        client.post('/login', data={'user': 'example-admin', 'password': 'example-pass'})
        response = client.patch('/api/user/password', json={'current_password': 'example-pass', 'password': 'short'})
        self.assertFalse(response.get_json()['success'])


class SetupTokenTests(OidcTestBase):
    def setUp(self):
        super().setUp()
        from pathlib import Path
        from unittest.mock import patch
        self.tmp = Path(__file__).resolve().parents[1] / '.tmp' / 'setup-token-tests'
        self.tmp.mkdir(parents=True, exist_ok=True)
        self.config_patch = patch('app.auth.CONFIG_DIR', str(self.tmp))
        self.config_patch.start()
        self.security_patch = patch('app.auth.set_security_settings')
        self.security_patch.start()
        auth.clear_setup_token()

    def tearDown(self):
        auth.clear_setup_token()
        self.security_patch.stop()
        self.config_patch.stop()
        super().tearDown()

    def signup(self, token=None):
        body = {'user': 'example-admin', 'password': 'example-admin-pass', 'admin_access': True,
                'shop_access': True, 'backup_access': True}
        if token is not None:
            body['setup_token'] = token
        return self.flask_app.test_client().post('/api/user/signup', json=body,
                                                 environ_base={'REMOTE_ADDR': '127.0.0.1'})

    def test_first_admin_requires_setup_token(self):
        self.assertEqual(self.signup().status_code, 403)
        self.assertEqual(self.signup('wrong-token').status_code, 403)
        self.assertEqual(auth.User.query.count(), 0)

    def test_first_admin_with_token_succeeds_and_clears_it(self):
        token = auth.get_setup_token()
        token_file = self.tmp / 'setup-token.txt'
        self.assertEqual(token_file.read_text().strip(), token)
        response = self.signup(token)
        self.assertTrue(response.get_json()['success'])
        self.assertEqual(auth.User.query.count(), 1)
        self.assertFalse(token_file.exists())

    def test_forwarding_headers_from_untrusted_peer_block_setup(self):
        for header in ('X-Real-IP', 'Forwarded', 'CF-Connecting-IP', 'X-Forwarded-Host'):
            with self.subTest(header=header):
                with self.flask_app.test_request_context('/users', headers={header: '203.0.113.9'},
                                                         environ_base={'REMOTE_ADDR': '127.0.0.1'}):
                    self.assertFalse(auth._bootstrap_request_allowed(self.settings))
        with self.flask_app.test_request_context('/users', environ_base={'REMOTE_ADDR': '127.0.0.1'}):
            self.assertTrue(auth._bootstrap_request_allowed(self.settings))


class LockoutHardeningTests(OidcTestBase):
    def setUp(self):
        super().setUp()
        self.make_user('example-user')
        self.settings['security'] = {'auth_ip_lockout_threshold': 2}

    def basic(self, username, password, remote):
        import base64
        token = base64.b64encode(f'{username}:{password}'.encode()).decode()
        return self.flask_app.test_request_context('/', headers={'Authorization': f'Basic {token}'},
                                                   environ_base={'REMOTE_ADDR': remote})

    def fail(self, remote, username='example-user'):
        auth._auth_failure_burst.clear()
        with self.basic(username, 'wrong-password', remote):
            from flask import request
            return auth.authenticate_basic_request(request)

    def test_ipv6_clients_in_one_slash64_share_a_lockout(self):
        self.fail('2001:db8:1:2::10')
        self.fail('2001:db8:1:2::20')
        self.assertIn('2001:db8:1:2::/64', auth._auth_ip_lockouts)
        result = self.fail('2001:db8:1:2::30')
        self.assertEqual(result['reason'], 'blocked')

    def test_distributed_guessing_locks_the_account(self):
        threshold = auth._account_lockout_config({'threshold': 2})['threshold']
        for index in range(threshold):
            self.fail(f'198.51.100.{index + 1}')
        self.assertIn('user:example-user', auth._auth_ip_lockouts)
        with self.basic('example-user', 'example-pass', '203.0.113.200'):
            from flask import request
            result = auth.authenticate_basic_request(request)
        self.assertEqual(result['reason'], 'blocked')

    def test_success_clears_account_failures(self):
        self.fail('198.51.100.1')
        with self.basic('example-user', 'example-pass', '198.51.100.2'):
            from flask import request
            self.assertTrue(auth.authenticate_basic_request(request)['ok'])
        self.assertNotIn('user:example-user', auth._auth_failed_attempts)

    def test_untrusted_forwarding_headers_are_reported(self):
        auth._proxy_warning.clear()
        with self.flask_app.test_request_context('/', headers={'X-Forwarded-For': '203.0.113.7'},
                                                 environ_base={'REMOTE_ADDR': '172.18.0.2'}):
            self.assertEqual(auth._effective_client_ip(self.settings), '172.18.0.2')
        warning = auth.get_proxy_trust_warning()
        self.assertEqual((warning['peer'], warning['header']), ('172.18.0.2', 'X-Forwarded-For'))
        auth._proxy_warning.clear()
        self.settings['security'] = {'trust_proxy_headers': True, 'trusted_proxies': ['172.18.0.0/16']}
        with self.flask_app.test_request_context('/', headers={'X-Forwarded-For': '203.0.113.7'},
                                                 environ_base={'REMOTE_ADDR': '172.18.0.2'}):
            self.assertEqual(auth._effective_client_ip(self.settings), '203.0.113.7')
        self.assertIsNone(auth.get_proxy_trust_warning())


class SaveFolderCollisionTests(OidcTestBase):
    def setUp(self):
        super().setUp()
        self.admin = self.make_user('example-admin', admin=True)
        self.user = self.make_user('alice')

    def test_names_that_share_a_save_folder_conflict(self):
        for name in ('alice', 'Alice', 'alice@', 'ali ce'.replace(' ', '')):
            with self.subTest(name=name):
                self.assertTrue(auth.username_conflicts(name))
        self.assertFalse(auth.username_conflicts('alice-2'))

    def test_rename_ignores_the_user_being_renamed(self):
        self.assertFalse(auth.username_conflicts('Alice', exclude_user_id=self.user.id))

    def test_signup_refuses_colliding_name(self):
        client = self.flask_app.test_client()
        client.post('/login', data={'user': 'example-admin', 'password': 'example-pass'})
        response = client.post('/api/user/signup', json={
            'user': 'ALICE', 'password': 'example-pass', 'admin_access': False,
            'shop_access': True, 'backup_access': True})
        self.assertEqual(response.status_code, 400)

    def test_sso_provisioning_avoids_save_folder_collisions(self):
        from app import oidc
        user, error = oidc.resolve_user(oidc.get_config(), {'iss': 'https://idp.example.test/realms/example',
                                                            'sub': 'subject-x', 'preferred_username': 'alice@'})
        self.assertIsNone(error)
        self.assertNotEqual(auth.save_dir_key(user.user), auth.save_dir_key('alice'))
        self.assertNotIn('@', user.user)


if __name__ == '__main__':
    unittest.main()
