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


if __name__ == '__main__':
    unittest.main()
