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


if __name__ == '__main__':
    unittest.main()
