import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

_IMPORT_ERROR = None
try:
    from flask import Flask, jsonify, make_response
    from flask_login import LoginManager, UserMixin, login_user

    from app import web_security
except ModuleNotFoundError as exc:
    _IMPORT_ERROR = exc


class _User(UserMixin if _IMPORT_ERROR is None else object):
    def __init__(self, user_id):
        self.id = user_id


class WebSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if _IMPORT_ERROR is not None:
            raise unittest.SkipTest(f'Missing dependency for web security tests: {_IMPORT_ERROR}')

    def setUp(self):
        self.settings = {'security': {}, 'shop': {}}
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(('AEROFOIL_HSTS', 'AEROFOIL_SECURE_COOKIES', 'AEROFOIL_CSRF'))}
        self.patches = [
            patch.dict(os.environ, env, clear=True),
            patch('app.web_security.load_settings', side_effect=lambda: self.settings),
        ]
        for p in self.patches:
            p.start()
        self.app = self.build_app()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()

    def build_app(self):
        app = Flask('web-security-tests')
        app.config['SECRET_KEY'] = 'example-test-key'
        web_security.init_app(app)
        manager = LoginManager()
        manager.init_app(app)
        manager.user_loader(lambda user_id: _User(user_id))

        @app.post('/action')
        def action():
            return jsonify({'success': True})

        @app.get('/cookie')
        def cookie():
            response = make_response('ok')
            response.set_cookie('example', 'value')
            return response

        @app.get('/remember')
        def remember():
            login_user(_User('1'), remember=True)
            return 'ok'

        return app

    def client_with_session(self):
        client = self.app.test_client()
        client.set_cookie('session', 'example-session')
        return client

    # --- headers -------------------------------------------------------------

    def test_security_headers_are_set(self):
        response = self.app.test_client().get('/cookie')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(response.headers['X-Frame-Options'], 'SAMEORIGIN')
        self.assertEqual(response.headers['Content-Security-Policy'], "frame-ancestors 'self'")
        self.assertEqual(response.headers['Referrer-Policy'], 'same-origin')
        self.assertNotIn('Strict-Transport-Security', response.headers)

    def test_hsts_is_opt_in_and_https_only(self):
        with patch.dict(os.environ, {'AEROFOIL_HSTS_MAX_AGE': '31536000'}):
            plain = self.app.test_client().get('/cookie')
            secure = self.app.test_client().get('/cookie', base_url='https://localhost')
        self.assertNotIn('Strict-Transport-Security', plain.headers)
        self.assertEqual(secure.headers['Strict-Transport-Security'], 'max-age=31536000')

    # --- Secure cookies ------------------------------------------------------

    def test_cookies_get_secure_over_https(self):
        response = self.app.test_client().get('/cookie', base_url='https://localhost')
        self.assertIn('Secure', response.headers['Set-Cookie'])

    def test_cookies_stay_plain_over_http(self):
        response = self.app.test_client().get('/cookie')
        self.assertNotIn('Secure', response.headers['Set-Cookie'])

    def test_trusted_proxy_https_marks_cookies_secure(self):
        self.settings['security'] = {'trust_proxy_headers': True, 'trusted_proxies': ['10.0.0.0/8']}
        response = self.app.test_client().get('/cookie', headers={'X-Forwarded-Proto': 'https'},
                                              environ_base={'REMOTE_ADDR': '10.0.0.5'})
        self.assertIn('Secure', response.headers['Set-Cookie'])
        spoofed = self.app.test_client().get('/cookie', headers={'X-Forwarded-Proto': 'https'},
                                             environ_base={'REMOTE_ADDR': '203.0.113.5'})
        self.assertNotIn('Secure', spoofed.headers['Set-Cookie'])

    def test_remember_cookie_is_secure_over_https(self):
        response = self.app.test_client().get('/remember', base_url='https://localhost')
        cookies = response.headers.getlist('Set-Cookie')
        remember = [c for c in cookies if c.startswith('remember_token=')]
        self.assertTrue(remember)
        self.assertTrue(all('Secure' in c for c in cookies))

    # --- same-origin check ---------------------------------------------------

    def test_cross_site_post_with_session_is_blocked(self):
        response = self.client_with_session().post('/action', headers={'Origin': 'https://evil.example'})
        self.assertEqual(response.status_code, 403)

    def test_null_origin_is_blocked(self):
        response = self.client_with_session().post('/action', headers={'Origin': 'null'})
        self.assertEqual(response.status_code, 403)

    def test_same_origin_post_is_allowed(self):
        response = self.client_with_session().post('/action', headers={'Origin': 'http://localhost'})
        self.assertEqual(response.status_code, 200)

    def test_referer_is_used_when_origin_missing(self):
        client = self.client_with_session()
        self.assertEqual(client.post('/action', headers={'Referer': 'https://evil.example/page'}).status_code, 403)
        self.assertEqual(client.post('/action', headers={'Referer': 'http://localhost/settings'}).status_code, 200)

    def test_requests_without_origin_or_cookie_or_with_basic_auth_pass(self):
        self.assertEqual(self.client_with_session().post('/action').status_code, 200)
        self.assertEqual(self.app.test_client().post('/action', headers={'Origin': 'https://evil.example'}).status_code, 200)
        basic = self.client_with_session().post('/action', headers={
            'Origin': 'https://evil.example', 'Authorization': 'Basic ZXhhbXBsZTpleGFtcGxl'})
        self.assertEqual(basic.status_code, 200)

    def test_forwarded_host_and_configured_origins_are_allowed(self):
        client = self.client_with_session()
        response = client.post('/action', headers={'Origin': 'https://aerofoil.example.com',
                                                   'X-Forwarded-Host': 'aerofoil.example.com'})
        self.assertEqual(response.status_code, 200)
        with patch.dict(os.environ, {'AEROFOIL_CSRF_TRUSTED_ORIGINS': 'https://aerofoil.example.com'}):
            response = client.post('/action', headers={'Origin': 'https://aerofoil.example.com'})
        self.assertEqual(response.status_code, 200)

    def test_check_can_be_disabled(self):
        self.settings['security'] = {'csrf_origin_check': False}
        response = self.client_with_session().post('/action', headers={'Origin': 'https://evil.example'})
        self.assertEqual(response.status_code, 200)


if __name__ == '__main__':
    unittest.main()
