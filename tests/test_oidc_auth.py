import copy
import os
import unittest
from pathlib import Path
from unittest.mock import patch


_IMPORT_ERROR = None
try:
    from flask import Flask
    from werkzeug.security import generate_password_hash

    from app import auth
    from app import app_passwords
    from app import oidc
    from app import settings as settings_module
    from app.constants import DEFAULT_SETTINGS
    from app.db import db, User
except ModuleNotFoundError as exc:
    _IMPORT_ERROR = exc

ISSUER = 'https://idp.example.test/realms/example'


def _base_oidc(**overrides):
    cfg = copy.deepcopy(DEFAULT_SETTINGS['oidc'])
    cfg.update({
        'enabled': True,
        'issuer': ISSUER,
        'client_id': 'aerofoil-example',
        'client_secret': 'example-client-secret',
    })
    cfg.update(overrides)
    return settings_module._normalize_oidc_settings(cfg)


class _FakeOAuthError(Exception):
    def __init__(self, error):
        super().__init__(error)
        self.error = error


class _FakeClient:
    def __init__(self, token=None, error=None, userinfo=None):
        self.token = token
        self.error = error
        self._userinfo = userinfo or {}

    def authorize_access_token(self):
        if self.error:
            raise self.error
        return self.token

    def userinfo(self, token=None):
        return self._userinfo

    def load_server_metadata(self):
        return {'end_session_endpoint': ISSUER + '/logout'}


class OidcTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if _IMPORT_ERROR is not None:
            raise unittest.SkipTest(f'Missing dependency for OIDC tests: {_IMPORT_ERROR}')
        cls.flask_app = Flask('oidc-tests', template_folder=str(Path(__file__).resolve().parents[1] / 'app/templates'))
        cls.flask_app.config.update(
            SQLALCHEMY_DATABASE_URI='sqlite://',
            TESTING=True,
            SECRET_KEY='example-test-key',
        )
        db.init_app(cls.flask_app)
        auth.login_manager.init_app(cls.flask_app)
        if getattr(auth.login_manager, '_user_callback', None) is None:
            auth.login_manager.user_loader(lambda user_id: db.session.get(User, int(user_id)))
        cls.flask_app.register_blueprint(auth.auth_blueprint)
        cls.flask_app.register_blueprint(oidc.oidc_blueprint)

    def setUp(self):
        self.ctx = self.flask_app.app_context()
        self.ctx.push()
        db.create_all()
        auth._invalidate_admin_exists_cache()
        auth._auth_failed_attempts.clear()
        auth._auth_ip_lockouts.clear()
        auth._auth_failure_burst.clear()
        self.settings = {'security': {}, 'oidc': _base_oidc()}
        env = {k: v for k, v in os.environ.items() if not k.startswith('AEROFOIL_OIDC_')}
        self.patches = [
            patch.dict(os.environ, env, clear=True),
            patch('app.settings.load_settings', side_effect=lambda *a, **k: self.settings),
            patch('app.oidc.load_settings', side_effect=lambda *a, **k: self.settings),
            patch('app.auth.load_settings', side_effect=lambda *a, **k: self.settings),
            patch('app.auth._log_login_event'),
            patch('app.oidc._log_login_event'),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        oidc.reset_client_cache()
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def set_oidc(self, **overrides):
        self.settings['oidc'] = _base_oidc(**overrides)

    def make_user(self, name, admin=False, shop=True, backup=False, auth_source='local',
                  password='example-pass', subject=None):
        user = User(
            user=name,
            password=generate_password_hash(password, method='scrypt'),
            admin_access=admin,
            shop_access=shop,
            backup_access=backup,
            cheat_access=True,
            auth_source=auth_source,
            oidc_issuer=ISSUER if subject else None,
            oidc_subject=subject,
        )
        db.session.add(user)
        db.session.commit()
        auth._invalidate_admin_exists_cache()
        return user


class SettingsTests(OidcTestBase):
    def test_scopes_always_include_openid(self):
        cfg = settings_module._normalize_oidc_settings({'scopes': 'profile, email groups'})
        self.assertEqual(cfg['scopes'], 'openid profile email groups')

    def test_group_lists_accept_lines_and_commas(self):
        cfg = settings_module._normalize_oidc_settings({'admin_groups': 'example-admins\nexample-ops, example-admins'})
        self.assertEqual(cfg['admin_groups'], ['example-admins', 'example-ops'])

    def test_validation_requires_https_for_public_issuers(self):
        errors = settings_module.validate_oidc_settings(_base_oidc(issuer='http://idp.example.test'))
        self.assertTrue(any('https' in e for e in errors))
        self.assertEqual(settings_module.validate_oidc_settings(_base_oidc(issuer='http://192.168.1.20:9000')), [])

    def test_validation_requires_client_id(self):
        errors = settings_module.validate_oidc_settings(_base_oidc(client_id=''))
        self.assertIn('Client ID is required.', errors)

    def test_env_overrides_apply_without_touching_stored_settings(self):
        self.set_oidc(client_secret='')
        with patch.dict(os.environ, {'AEROFOIL_OIDC_CLIENT_SECRET': 'env-secret'}):
            effective = settings_module.get_effective_oidc_settings(self.settings)
        self.assertEqual(effective['client_secret'], 'env-secret')
        self.assertEqual(self.settings['oidc']['client_secret'], '')

    def test_masked_secret_keeps_stored_value(self):
        tmp_dir = Path(__file__).resolve().parents[1] / '.tmp'
        tmp_dir.mkdir(exist_ok=True)
        config_file = tmp_dir / 'oidc-settings-test.yaml'
        try:
            with patch('app.settings.CONFIG_FILE', str(config_file)):
                saved = settings_module.set_oidc_settings({'client_secret': settings_module.OIDC_SECRET_MASK, 'display_name': 'Example'})
            self.assertEqual(saved['client_secret'], 'example-client-secret')
            self.assertEqual(saved['display_name'], 'Example')
        finally:
            if config_file.exists():
                config_file.unlink()

    def test_settings_payload_masks_secret(self):
        with self.flask_app.test_request_context('/'):
            payload = oidc.settings_payload(self.settings)
        self.assertEqual(payload['client_secret'], settings_module.OIDC_SECRET_MASK)
        self.assertTrue(payload['callback_url'].endswith('/login/oidc/callback'))


class ClaimMappingTests(OidcTestBase):
    def test_dotted_groups_claim(self):
        claims = {'realm_access': {'roles': ['example-admins', 'offline_access']}}
        self.assertEqual(oidc.extract_groups(claims, 'realm_access.roles'), ['example-admins', 'offline_access'])
        self.assertIsNone(oidc.extract_groups(claims, 'groups'))

    def test_group_mapping_ignores_case_and_leading_slash(self):
        cfg = _base_oidc(admin_groups=['example-admins'], shop_groups=['example-shop'])
        flags, matched = oidc.map_groups(cfg, ['/Example-Admins'])
        self.assertEqual(flags, {'admin_access': True, 'shop_access': False})
        self.assertTrue(matched)

    def test_unmapped_flags_are_left_out(self):
        flags, matched = oidc.map_groups(_base_oidc(), ['anything'])
        self.assertEqual(flags, {})
        self.assertFalse(matched)

    def test_username_falls_back_to_email_then_subject(self):
        cfg = _base_oidc()
        self.assertEqual(oidc.username_from_claims(cfg, {'preferred_username': 'Example User', 'sub': 's'}), 'Example-User')
        self.assertEqual(oidc.username_from_claims(cfg, {'email': 'example@example.test', 'sub': 's'}), 'example')
        self.assertEqual(oidc.username_from_claims(cfg, {'sub': 'abc-123'}), 'abc-123')

    def test_safe_next_url_rejects_external_targets(self):
        self.assertEqual(oidc.safe_next_url('/settings#authentication'), '/settings#authentication')
        for bad in ('https://evil.example', '//evil.example', '/\\evil.example', 'settings', ''):
            self.assertEqual(oidc.safe_next_url(bad), '/')

    def test_forwarded_headers_only_trusted_from_trusted_proxy(self):
        headers = {'X-Forwarded-Proto': 'https', 'X-Forwarded-Host': 'aerofoil.example.test'}
        with self.flask_app.test_request_context('/', headers=headers, environ_base={'REMOTE_ADDR': '203.0.113.5'}):
            self.assertEqual(oidc.external_base_url(self.settings), 'http://localhost')
        self.settings['security'] = {'trust_proxy_headers': True, 'trusted_proxies': ['203.0.113.0/24']}
        with self.flask_app.test_request_context('/', headers=headers, environ_base={'REMOTE_ADDR': '203.0.113.5'}):
            self.assertEqual(oidc.external_base_url(self.settings), 'https://aerofoil.example.test')


class ResolveUserTests(OidcTestBase):
    def claims(self, sub='subject-1', **extra):
        data = {'iss': ISSUER, 'sub': sub, 'preferred_username': 'example-user'}
        data.update(extra)
        return data

    def test_linked_subject_signs_in_existing_user(self):
        existing = self.make_user('example-linked', subject='subject-1', auth_source='oidc')
        user, error = oidc.resolve_user(_base_oidc(), self.claims())
        self.assertIsNone(error)
        self.assertEqual(user.id, existing.id)

    def test_provisioning_creates_sso_user_with_shop_access(self):
        user, error = oidc.resolve_user(_base_oidc(), self.claims())
        self.assertIsNone(error)
        self.assertEqual(user.user, 'example-user')
        self.assertEqual(user.auth_source, 'oidc')
        self.assertTrue(user.shop_access)
        self.assertFalse(user.admin_access)

    def test_provisioning_never_links_to_local_account_with_same_name(self):
        local = self.make_user('example-user')
        user, error = oidc.resolve_user(_base_oidc(), self.claims())
        self.assertIsNone(error)
        self.assertNotEqual(user.id, local.id)
        self.assertEqual(user.user, 'example-user-2')
        self.assertIsNone(db.session.get(User, local.id).oidc_subject)

    def test_provisioning_disabled_rejects_unknown_subject(self):
        user, error = oidc.resolve_user(_base_oidc(auto_provision=False), self.claims())
        self.assertIsNone(user)
        self.assertEqual(error, 'not_authorized')

    def test_require_group_rejects_unmatched_users(self):
        cfg = _base_oidc(require_group=True, shop_groups=['example-shop'])
        _, error = oidc.resolve_user(cfg, self.claims(groups=['other']))
        self.assertEqual(error, 'not_authorized')
        user, error = oidc.resolve_user(cfg, self.claims(groups=['example-shop']))
        self.assertIsNone(error)
        self.assertTrue(user.shop_access)

    def test_mapped_flags_are_recomputed_each_login(self):
        cfg = _base_oidc(admin_groups=['example-admins'], backup_groups=['example-backup'])
        self.make_user('example-other-admin', admin=True)
        user, _ = oidc.resolve_user(cfg, self.claims(groups=['example-admins']))
        self.assertTrue(user.admin_access)
        self.assertTrue(user.backup_access)
        user, _ = oidc.resolve_user(cfg, self.claims(groups=[]))
        self.assertFalse(user.admin_access)
        self.assertFalse(user.backup_access)

    def test_last_admin_is_not_demoted(self):
        self.make_user('example-admin', admin=True, subject='subject-1', auth_source='oidc')
        user, _ = oidc.resolve_user(_base_oidc(admin_groups=['example-admins']), self.claims(groups=[]))
        self.assertTrue(user.admin_access)

    def test_frozen_user_is_rejected(self):
        frozen = self.make_user('example-frozen', subject='subject-1', auth_source='oidc')
        frozen.frozen = True
        db.session.commit()
        _, error = oidc.resolve_user(_base_oidc(), self.claims())
        self.assertEqual(error, 'frozen')


class CallbackTests(OidcTestBase):
    def setUp(self):
        super().setUp()
        self.make_user('example-admin', admin=True)

    def run_callback(self, client):
        with patch('app.oidc.get_client', return_value=client), \
                patch('authlib.integrations.base_client.OAuthError', _FakeOAuthError):
            test_client = self.flask_app.test_client()
            with test_client.session_transaction() as sess:
                sess[oidc.SESSION_FLOW_KEY] = {'next': '/settings'}
            response = test_client.get('/login/oidc/callback?code=x&state=y')
            with test_client.session_transaction() as sess:
                session_data = dict(sess)
        return response, session_data

    def test_successful_callback_logs_in_and_redirects_to_next(self):
        token = {'userinfo': {'iss': ISSUER, 'sub': 'subject-9', 'preferred_username': 'example-sso'}}
        response, session_data = self.run_callback(_FakeClient(token=token))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers['Location'], '/settings')
        self.assertTrue(session_data.get(oidc.SESSION_SOURCE_KEY))
        self.assertIsNotNone(User.query.filter_by(oidc_subject='subject-9').first())

    def test_cancelled_sign_in_shows_cancelled_message(self):
        response, _ = self.run_callback(_FakeClient(error=_FakeOAuthError('access_denied')))
        self.assertIn('sso_error=cancelled', response.headers['Location'])

    def test_bad_state_is_reported_as_failure(self):
        response, session_data = self.run_callback(_FakeClient(error=_FakeOAuthError('mismatching_state')))
        self.assertIn('sso_error=failed', response.headers['Location'])
        self.assertNotIn('_user_id', session_data)

    def test_groups_are_fetched_from_userinfo_when_missing(self):
        self.set_oidc(admin_groups=['example-admins'])
        token = {'userinfo': {'iss': ISSUER, 'sub': 'subject-9', 'preferred_username': 'example-sso'}}
        client = _FakeClient(token=token, userinfo={'sub': 'subject-9', 'groups': ['example-admins']})
        self.run_callback(client)
        self.assertTrue(User.query.filter_by(oidc_subject='subject-9').first().admin_access)

    def test_sso_is_unavailable_before_first_admin(self):
        User.query.delete()
        db.session.commit()
        auth._invalidate_admin_exists_cache()
        response = self.flask_app.test_client().get('/login/oidc')
        self.assertIn('sso_error=not_configured', response.headers['Location'])


class LocalLoginPolicyTests(OidcTestBase):
    def setUp(self):
        super().setUp()
        self.admin = self.make_user('example-admin', admin=True)

    def login(self, username, query=''):
        client = self.flask_app.test_client()
        client.post('/login' + query, data={'user': username, 'password': 'example-pass'})
        with client.session_transaction() as sess:
            return sess.get('_user_id')

    def test_login_page_hides_password_form_when_local_login_disabled(self):
        self.set_oidc(allow_local_login=False)
        with patch('app.auth.render_template', side_effect=lambda *a, **k: k) as render:
            client = self.flask_app.test_client()
            client.get('/login')
            context = render.call_args.kwargs
            self.assertTrue(context['sso_enabled'])
            self.assertFalse(context['show_local_login'])
            client.get('/login?local=1')
            self.assertTrue(render.call_args.kwargs['show_local_login'])

    def test_sso_accounts_cannot_use_password_form(self):
        self.make_user('example-sso', auth_source='oidc', subject='subject-1')
        self.assertIsNone(self.login('example-sso'))

    def test_restricted_local_login_allows_only_admins(self):
        self.make_user('example-user')
        self.set_oidc(allow_local_login=False)
        self.assertIsNone(self.login('example-user', '?local=1'))
        self.assertEqual(self.login('example-admin', '?local=1'), str(self.admin.id))

    def test_disable_local_basic_auth_keeps_app_passwords_working(self):
        user = self.make_user('example-user')
        row, secret = app_passwords.create_app_password(user, 'Example Switch', ['shop'])
        self.set_oidc(disable_local_basic_auth=True)
        self.assertEqual(auth.authenticate_basic_credentials('example-user', 'example-pass')['reason'], 'local_disabled')
        self.assertTrue(auth.authenticate_basic_credentials(row.login_name, secret)['ok'])


if __name__ == '__main__':
    unittest.main()
