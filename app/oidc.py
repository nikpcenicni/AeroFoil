"""Optional OpenID Connect sign-in for the web UI.

Authlib handles discovery, state, nonce, PKCE and ID token validation. This
module maps the validated claims onto AeroFoil users and access flags.
"""

import logging
import re
import secrets
import threading
from urllib.parse import urlencode, urlparse

import requests
from flask import Blueprint, current_app, jsonify, redirect, request, session, url_for
from flask_login import current_user, login_required, login_user
from werkzeug.security import generate_password_hash

from app import app_passwords
from app.auth import (
    _effective_client_ip,
    _get_auth_protection_config,
    _is_ip_blocked,
    _log_login_event,
    _peer_is_trusted_proxy,
    _trust_proxy_headers,
    access_required,
    admin_account_created,
)
from app.db import db, User, utc_now
from app.settings import (
    OIDC_SECRET_MASK,
    get_effective_oidc_settings,
    get_oidc_env_overrides,
    load_settings,
    validate_oidc_settings,
)

logger = logging.getLogger('main')

oidc_blueprint = Blueprint('oidc', __name__)

CLIENT_NAME = 'aerofoil'
SESSION_FLOW_KEY = 'oidc_flow'
SESSION_SOURCE_KEY = 'auth_via_oidc'
USERNAME_MAX_LENGTH = 100
DISCOVERY_TIMEOUT_S = 10

ERROR_MESSAGES = {
    'not_configured': 'Single sign-on is not configured.',
    'cancelled': 'Sign-in was cancelled.',
    'failed': 'Single sign-on failed. Try again.',
    'not_authorized': 'Your account is not authorised for AeroFoil.',
    'frozen': 'Your account is frozen.',
    'unreachable': 'The sign-in provider could not be reached. Try again or use local login.',
    'blocked': 'Sign-in is blocked from this network.',
    'already_linked': 'That sign-in account is already linked to another AeroFoil user.',
}

_client_lock = threading.Lock()
_client_cache = {'signature': None, 'client': None}


# --- Configuration ----------------------------------------------------------

def get_config(settings=None):
    return get_effective_oidc_settings(settings)


def is_configured(cfg=None):
    cfg = cfg if cfg is not None else get_config()
    return bool(cfg.get('enabled') and cfg.get('issuer') and cfg.get('client_id')) and not validate_oidc_settings(cfg)


def is_available(cfg=None):
    """SSO is offered only once an admin exists; the first admin is always local."""
    return is_configured(cfg) and admin_account_created()


def normalize_issuer(issuer):
    """Compare issuers without a trailing slash; some providers publish one, some do not."""
    return str(issuer or '').strip().rstrip('/')


def discovery_url(issuer):
    return f"{str(issuer or '').rstrip('/')}/.well-known/openid-configuration"


def _client_signature(cfg):
    return (cfg.get('issuer'), cfg.get('client_id'), cfg.get('client_secret'), cfg.get('scopes'))


def get_client(cfg=None):
    """Return an Authlib client, rebuilt whenever the provider settings change."""
    from authlib.integrations.flask_client import OAuth

    cfg = cfg if cfg is not None else get_config()
    signature = _client_signature(cfg)
    with _client_lock:
        if _client_cache['client'] is not None and _client_cache['signature'] == signature:
            return _client_cache['client']
        oauth = OAuth(current_app._get_current_object())
        client_kwargs = {'scope': cfg.get('scopes') or 'openid', 'code_challenge_method': 'S256'}
        if not cfg.get('client_secret'):
            client_kwargs['token_endpoint_auth_method'] = 'none'
        client = oauth.register(
            CLIENT_NAME,
            client_id=cfg.get('client_id'),
            client_secret=cfg.get('client_secret') or None,
            server_metadata_url=discovery_url(cfg.get('issuer')),
            client_kwargs=client_kwargs,
        )
        _client_cache['client'] = client
        _client_cache['signature'] = signature
        return client


def reset_client_cache():
    with _client_lock:
        _client_cache['client'] = None
        _client_cache['signature'] = None


# --- URLs -------------------------------------------------------------------

def safe_next_url(value):
    """Only allow same-origin relative paths as post-login targets."""
    text = str(value or '').strip()
    if not text.startswith('/') or text.startswith('//') or '\\' in text:
        return '/'
    parsed = urlparse(text)
    if parsed.scheme or parsed.netloc:
        return '/'
    return text


def external_base_url(settings=None):
    """Base URL as seen by the browser, trusting forwarded headers only from trusted proxies."""
    settings = settings if settings is not None else load_settings()
    scheme = request.scheme
    host = request.host
    if _trust_proxy_headers(settings) and _peer_is_trusted_proxy(settings):
        forwarded_proto = (request.headers.get('X-Forwarded-Proto') or '').split(',')[0].strip().lower()
        forwarded_host = (request.headers.get('X-Forwarded-Host') or '').split(',')[0].strip()
        if forwarded_proto in ('http', 'https'):
            scheme = forwarded_proto
        if forwarded_host:
            host = forwarded_host
    return f'{scheme}://{host}'


def callback_url(cfg, settings=None):
    if cfg.get('redirect_uri'):
        return cfg['redirect_uri']
    return external_base_url(settings) + url_for('oidc.callback')


def login_error_redirect(code):
    return redirect(url_for('auth.login', sso_error=code))


# --- Claims -----------------------------------------------------------------

def claim_value(claims, path):
    current = claims
    for part in str(path or '').split('.'):
        if not part:
            return None
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def extract_groups(claims, groups_claim):
    raw = claim_value(claims, groups_claim)
    if raw is None:
        return None
    if isinstance(raw, str):
        raw = re.split(r'[\s,]+', raw)
    if not isinstance(raw, (list, tuple, set)):
        return []
    return [str(item).strip() for item in raw if str(item or '').strip()]


def _group_key(value):
    return str(value or '').strip().lstrip('/').lower()


def map_groups(cfg, groups):
    """Return ({flag: bool} for mapped flags only, matched_any)."""
    have = {_group_key(group) for group in (groups or [])}
    flags = {}
    matched_any = False
    for flag, setting_key in (('admin_access', 'admin_groups'), ('shop_access', 'shop_groups'),
                              ('backup_access', 'backup_groups')):
        wanted = {_group_key(group) for group in (cfg.get(setting_key) or []) if _group_key(group)}
        if not wanted:
            continue
        hit = bool(have & wanted)
        flags[flag] = hit
        matched_any = matched_any or hit
    return flags, matched_any


def _sanitize_username(value):
    text = re.sub(r'[^A-Za-z0-9._@-]+', '-', str(value or '').strip()).strip('-.')
    return text[:USERNAME_MAX_LENGTH - 4]


def username_from_claims(cfg, claims):
    candidates = [claim_value(claims, cfg.get('username_claim'))]
    email = claim_value(claims, 'email')
    if email:
        candidates.append(str(email).split('@', 1)[0])
    candidates.append(claims.get('sub'))
    for candidate in candidates:
        if isinstance(candidate, (str, int)):
            name = _sanitize_username(candidate)
            if name:
                return name
    return 'sso-user'


def _username_taken(name):
    return User.query.filter_by(user=name).first() is not None or app_passwords.is_app_password_login_name(name)


def unique_username(base):
    if not _username_taken(base):
        return base
    for index in range(2, 1000):
        candidate = f'{base}-{index}'
        if not _username_taken(candidate):
            return candidate
    return f'{base}-{secrets.token_hex(3)}'


# --- User resolution --------------------------------------------------------

def _apply_flags(user, mapped):
    for flag, value in mapped.items():
        if flag == 'admin_access' and not value and bool(user.admin_access):
            remaining = User.query.filter(User.admin_access.is_(True), User.id != user.id).count()
            if remaining == 0:
                logger.warning('Keeping admin access for %s: it is the last admin account.', user.user)
                continue
        setattr(user, flag, bool(value))
    if user.admin_access:
        user.shop_access = True
        user.backup_access = True
        user.cheat_access = True


def resolve_user(cfg, claims):
    """Find or provision the user for validated claims. Returns (user, error_code)."""
    issuer = normalize_issuer(claims.get('iss'))
    subject = str(claims.get('sub') or '').strip()
    if not issuer or not subject:
        return None, 'failed'

    groups = extract_groups(claims, cfg.get('groups_claim')) or []
    mapped, matched_any = map_groups(cfg, groups)
    if cfg.get('require_group') and not matched_any:
        return None, 'not_authorized'

    user = User.query.filter_by(oidc_issuer=issuer, oidc_subject=subject).first()
    if user is None:
        if not cfg.get('auto_provision'):
            return None, 'not_authorized'
        user = User(
            user=unique_username(username_from_claims(cfg, claims)),
            password=generate_password_hash(secrets.token_urlsafe(48), method='scrypt'),
            admin_access=False,
            shop_access=True,
            backup_access=False,
            cheat_access=True,
            auth_source='oidc',
            oidc_issuer=issuer,
            oidc_subject=subject,
        )
        db.session.add(user)
        logger.info('Provisioning SSO user %s.', user.user)

    _apply_flags(user, mapped)
    db.session.commit()

    if getattr(user, 'frozen', False):
        return user, 'frozen'
    return user, None


# --- Routes -----------------------------------------------------------------

def _flow_error(flow, code):
    if flow.get('intent') == 'link':
        return redirect(url_for('auth.profile', sso_error=code))
    return login_error_redirect(code)


@oidc_blueprint.route('/login/oidc')
def start():
    cfg = get_config()
    linking = request.args.get('intent') == 'link'
    if not is_available(cfg):
        return _flow_error({'intent': 'link' if linking else ''}, 'not_configured')
    if linking:
        if not current_user.is_authenticated:
            return redirect(url_for('auth.login', next=url_for('auth.profile')))
        if str(getattr(current_user, 'auth_source', 'local') or 'local') != 'local':
            return redirect(url_for('auth.profile'))
        session[SESSION_FLOW_KEY] = {'next': url_for('auth.profile'), 'intent': 'link', 'user_id': current_user.id}
    else:
        if current_user.is_authenticated:
            return redirect(safe_next_url(request.args.get('next')))
        session[SESSION_FLOW_KEY] = {'next': safe_next_url(request.args.get('next'))}
    try:
        return get_client(cfg).authorize_redirect(callback_url(cfg))
    except Exception as exc:
        logger.warning('SSO start failed: %s', exc)
        reset_client_cache()
        return _flow_error(session.get(SESSION_FLOW_KEY) or {}, 'unreachable')


def _merge_userinfo_groups(cfg, client, token, claims):
    """Some providers only expose groups on the userinfo endpoint."""
    if extract_groups(claims, cfg.get('groups_claim')) is not None:
        return
    if not any(cfg.get(key) for key in ('admin_groups', 'shop_groups', 'backup_groups')):
        return
    try:
        extra = dict(client.userinfo(token=token) or {})
        if str(extra.get('sub') or '') == str(claims.get('sub') or ''):
            for key, value in extra.items():
                claims.setdefault(key, value)
    except Exception as exc:
        logger.info('SSO userinfo lookup failed: %s', exc)


def link_identity(user, issuer, subject):
    """Attach an SSO identity to a user. Returns an error code or None."""
    issuer = normalize_issuer(issuer)
    subject = str(subject or '').strip()
    if not issuer or not subject:
        return 'failed'
    owner = User.query.filter_by(oidc_issuer=issuer, oidc_subject=subject).first()
    if owner is not None and owner.id != user.id:
        return 'already_linked'
    user.oidc_issuer = issuer
    user.oidc_subject = subject
    db.session.commit()
    return None


def _finish_link(flow, claims):
    user_id = flow.get('user_id')
    if not current_user.is_authenticated or int(getattr(current_user, 'id', 0) or 0) != int(user_id or -1):
        return _flow_error(flow, 'failed')
    user = db.session.get(User, int(user_id))
    error = link_identity(user, claims.get('iss'), claims.get('sub'))
    if error:
        _log_login_event(f'oidc_link_failed_{error}', username=user.user, ok=False, status_code=409, window_s=15)
        return _flow_error(flow, error)
    _log_login_event('oidc_link', username=user.user, ok=True, status_code=200, window_s=0)
    logger.info('Linked SSO identity to user %s.', user.user)
    return redirect(url_for('auth.profile', sso='linked'))


@oidc_blueprint.route('/login/oidc/callback')
def callback():
    from authlib.integrations.base_client import OAuthError

    flow = session.pop(SESSION_FLOW_KEY, None) or {}
    cfg = get_config()
    if not is_available(cfg):
        return _flow_error(flow, 'not_configured')

    settings = load_settings()
    blocked, _, _ = _is_ip_blocked(_effective_client_ip(settings), _get_auth_protection_config(settings))
    if blocked:
        _log_login_event('oidc_login_blocked_ip', username=None, ok=False, status_code=403, window_s=15)
        return _flow_error(flow, 'blocked')

    client = get_client(cfg)
    try:
        token = client.authorize_access_token()
    except OAuthError as exc:
        code = 'cancelled' if getattr(exc, 'error', '') == 'access_denied' else 'failed'
        logger.warning('SSO callback rejected: %s', exc)
        _log_login_event(f'oidc_login_failed_{code}', username=None, ok=False, status_code=401, window_s=15)
        return _flow_error(flow, code)
    except Exception as exc:
        logger.warning('SSO callback failed: %s', exc)
        _log_login_event('oidc_login_failed_error', username=None, ok=False, status_code=401, window_s=15)
        return _flow_error(flow, 'failed')

    claims = dict(token.get('userinfo') or {})
    if not claims:
        logger.warning('SSO callback returned no ID token claims.')
        return _flow_error(flow, 'failed')

    if flow.get('intent') == 'link':
        return _finish_link(flow, claims)

    _merge_userinfo_groups(cfg, client, token, claims)
    user, error = resolve_user(cfg, claims)
    username = getattr(user, 'user', None)
    if error:
        _log_login_event(f'oidc_login_failed_{error}', username=username, ok=False, status_code=403, window_s=15)
        return login_error_redirect(error)

    user.last_sso_login_at = utc_now()
    db.session.commit()
    login_user(user, remember=False)
    session[SESSION_SOURCE_KEY] = True
    _log_login_event('oidc_login_success', username=username, ok=True, status_code=200, window_s=0)
    logger.info('SSO login for user %s.', username)
    return redirect(safe_next_url(flow.get('next')))


def end_session_redirect(post_logout_url):
    """Return a provider logout redirect, or None when unsupported or disabled."""
    cfg = get_config()
    if not cfg.get('end_session') or not is_configured(cfg):
        return None
    try:
        metadata = get_client(cfg).load_server_metadata()
    except Exception:
        return None
    endpoint = metadata.get('end_session_endpoint')
    if not endpoint:
        return None
    params = {'client_id': cfg.get('client_id'), 'post_logout_redirect_uri': post_logout_url}
    separator = '&' if '?' in endpoint else '?'
    return redirect(f'{endpoint}{separator}{urlencode(params)}')


# --- Login page and settings helpers ---------------------------------------

def login_page_context():
    cfg = get_config()
    available = is_available(cfg)
    local_requested = request.args.get('local') == '1'
    return {
        'sso_enabled': available,
        'sso_display_name': cfg.get('display_name') or 'SSO',
        'show_local_login': (not available) or cfg.get('allow_local_login') or local_requested,
        'sso_error': ERROR_MESSAGES.get(request.args.get('sso_error') or ''),
    }


def local_login_restricted(cfg=None):
    """True when only break-glass local admins may use the password form."""
    cfg = cfg if cfg is not None else get_config()
    return is_available(cfg) and not cfg.get('allow_local_login')


def local_basic_auth_disabled(cfg=None):
    cfg = cfg if cfg is not None else get_config()
    return is_configured(cfg) and bool(cfg.get('disable_local_basic_auth'))


def settings_payload(settings=None):
    settings = settings if settings is not None else load_settings()
    stored = dict((settings or {}).get('oidc') or {})
    overrides = get_oidc_env_overrides()
    effective = get_effective_oidc_settings(settings)
    payload = dict(effective)
    payload['client_secret'] = OIDC_SECRET_MASK if effective.get('client_secret') else ''
    payload['env_locked'] = sorted(overrides.keys())
    payload['stored_has_secret'] = bool(stored.get('client_secret'))
    try:
        payload['callback_url'] = callback_url(effective, settings)
    except Exception:
        payload['callback_url'] = ''
    payload['errors'] = validate_oidc_settings(effective)
    payload['app_password_max_days'] = int(((settings or {}).get('security') or {}).get('app_password_max_days') or 0)
    return payload


def test_discovery(issuer):
    """Fetch the discovery document and summarise it for the settings page."""
    issuer = str(issuer or '').strip().rstrip('/')
    if not issuer:
        return {'success': False, 'error': 'Issuer is required.'}
    try:
        response = requests.get(discovery_url(issuer), timeout=DISCOVERY_TIMEOUT_S)
    except requests.RequestException as exc:
        return {'success': False, 'error': f'Could not reach the issuer: {exc.__class__.__name__}.'}
    if response.status_code != 200:
        return {'success': False, 'error': f'Discovery returned HTTP {response.status_code}.'}
    try:
        metadata = response.json()
    except ValueError:
        return {'success': False, 'error': 'Discovery response is not JSON.'}
    if not isinstance(metadata, dict):
        return {'success': False, 'error': 'Discovery response is not a JSON object.'}
    reported_issuer = str(metadata.get('issuer') or '').rstrip('/')
    if reported_issuer != issuer:
        return {'success': False, 'error': f'Issuer mismatch: provider reports "{reported_issuer}".'}
    missing = [key for key in ('authorization_endpoint', 'token_endpoint', 'jwks_uri') if not metadata.get(key)]
    if missing:
        return {'success': False, 'error': 'Discovery is missing: ' + ', '.join(missing) + '.'}
    return {
        'success': True,
        'issuer': reported_issuer,
        'authorization_endpoint': metadata.get('authorization_endpoint'),
        'token_endpoint': metadata.get('token_endpoint'),
        'userinfo_endpoint': metadata.get('userinfo_endpoint') or '',
        'end_session_endpoint': metadata.get('end_session_endpoint') or '',
        'scopes_supported': metadata.get('scopes_supported') or [],
        'claims_supported': metadata.get('claims_supported') or [],
    }


@oidc_blueprint.route('/api/settings/oidc', methods=['GET'])
@access_required('admin')
def get_oidc_settings_api():
    return jsonify({'success': True, 'oidc': settings_payload()})


@oidc_blueprint.route('/api/settings/oidc', methods=['POST'])
@access_required('admin')
def set_oidc_settings_api():
    from app.settings import set_oidc_settings, _normalize_oidc_settings

    from app.settings import set_security_settings

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'success': False, 'errors': ['Invalid request.']}), 400
    max_days = None
    if 'app_password_max_days' in data:
        try:
            max_days = int(data.get('app_password_max_days') or 0)
        except (TypeError, ValueError):
            max_days = -1
        if max_days < 0 or max_days > 3650:
            return jsonify({'success': False, 'errors': ['App password lifetime must be between 0 and 3650 days.']}), 400
    allowed = set((load_settings().get('oidc') or {}).keys())
    updates = {key: value for key, value in data.items() if key in allowed}
    # Fields controlled by environment variables are read-only in the UI.
    for key in get_oidc_env_overrides():
        updates.pop(key, None)

    candidate = dict(load_settings().get('oidc') or {})
    candidate.update({k: v for k, v in updates.items() if not (k == 'client_secret' and v == OIDC_SECRET_MASK)})
    effective = dict(_normalize_oidc_settings(candidate))
    effective.update(get_oidc_env_overrides())
    errors = validate_oidc_settings(_normalize_oidc_settings(effective))
    if errors:
        return jsonify({'success': False, 'errors': errors}), 400

    set_oidc_settings(updates)
    if max_days is not None:
        set_security_settings({'app_password_max_days': max_days})
    reset_client_cache()
    logger.info('OIDC settings updated.')
    return jsonify({'success': True, 'errors': [], 'oidc': settings_payload()})


@oidc_blueprint.route('/api/settings/oidc/test', methods=['POST'])
@access_required('admin')
def test_oidc_settings_api():
    data = request.get_json(silent=True) or {}
    issuer = data.get('issuer')
    if 'issuer' in get_oidc_env_overrides() or not issuer:
        issuer = get_config().get('issuer')
    return jsonify(test_discovery(issuer))


# --- Account linking --------------------------------------------------------

def managed_flags(cfg, user):
    """Permission flags that group mappings overwrite at each SSO sign-in for this user."""
    if not is_configured(cfg) or not getattr(user, 'oidc_subject', None):
        return []
    out = []
    for flag, key in (('admin_access', 'admin_groups'), ('shop_access', 'shop_groups'),
                      ('backup_access', 'backup_groups')):
        if cfg.get(key):
            out.append(flag)
    return out


def _other_local_admin_exists(user):
    return User.query.filter(
        User.admin_access.is_(True),
        User.auth_source == 'local',
        User.id != user.id,
    ).count() > 0


def account_status(user, cfg=None):
    cfg = cfg if cfg is not None else get_config()
    linked = bool(getattr(user, 'oidc_subject', None))
    local = str(getattr(user, 'auth_source', 'local') or 'local') == 'local'
    sso_only_blocked = ''
    if linked and local and bool(user.admin_access) and not _other_local_admin_exists(user):
        sso_only_blocked = 'Keep at least one admin with a local password for recovery.'
    return {
        'available': is_available(cfg),
        'display_name': cfg.get('display_name') or 'SSO',
        'linked': linked,
        'auth_source': 'local' if local else 'oidc',
        'subject': getattr(user, 'oidc_subject', None) or '',
        'issuer': getattr(user, 'oidc_issuer', None) or '',
        'can_link': local and not linked,
        'can_unlink': local and linked,
        'can_sso_only': local and linked and not sso_only_blocked,
        'sso_only_blocked_reason': sso_only_blocked,
    }


@oidc_blueprint.route('/api/user/oidc', methods=['GET'])
@login_required
def account_status_api():
    user = db.session.get(User, int(current_user.id))
    return jsonify({'success': True, 'sso': account_status(user)})


def _target_user(data):
    """Resolve the user to act on; non-admins may only act on themselves."""
    requester = db.session.get(User, int(current_user.id))
    raw_id = (data or {}).get('user_id')
    if raw_id in (None, ''):
        return requester, requester, None
    try:
        target_id = int(raw_id)
    except (TypeError, ValueError):
        return requester, None, (jsonify({'success': False, 'errors': ['Invalid user id.']}), 400)
    if target_id != requester.id and not bool(requester.admin_access):
        return requester, None, (jsonify({'success': False, 'errors': ['Forbidden.']}), 403)
    target = db.session.get(User, target_id)
    if target is None:
        return requester, None, (jsonify({'success': False, 'errors': ['User not found.']}), 404)
    return requester, target, None


@oidc_blueprint.route('/api/user/oidc/unlink', methods=['POST'])
@login_required
def unlink_api():
    requester, target, error_response = _target_user(request.get_json(silent=True) or {})
    if error_response:
        return error_response
    acting_as_admin = target.id != requester.id or bool(requester.admin_access)
    is_local = str(target.auth_source or 'local') == 'local'
    if not target.oidc_subject:
        return jsonify({'success': False, 'errors': ['No single sign-on account is linked.']}), 400
    if not is_local and not acting_as_admin:
        return jsonify({'success': False, 'errors': ['Ask an admin to unlink an SSO-only account.']}), 400
    notes = []
    target.oidc_issuer = None
    target.oidc_subject = None
    if not is_local:
        # The stored password is random, so an admin must set one before the user can sign in.
        target.auth_source = 'local'
        notes.append('Set a new password for this user before they can sign in.')
    db.session.commit()
    _log_login_event('oidc_unlink', username=target.user, ok=True, status_code=200, window_s=0)
    logger.info('Unlinked SSO identity from user %s.', target.user)
    return jsonify({'success': True, 'notes': notes, 'sso': account_status(target)})


@oidc_blueprint.route('/api/user/oidc/sso-only', methods=['POST'])
@login_required
def sso_only_api():
    user = db.session.get(User, int(current_user.id))
    status = account_status(user)
    if not status['can_sso_only']:
        reason = status['sso_only_blocked_reason'] or 'Link a single sign-on account first.'
        return jsonify({'success': False, 'errors': [reason]}), 400
    user.auth_source = 'oidc'
    user.password = generate_password_hash(secrets.token_urlsafe(48), method='scrypt')
    db.session.commit()
    _log_login_event('oidc_sso_only', username=user.user, ok=True, status_code=200, window_s=0)
    logger.info('User %s switched to SSO-only sign-in.', user.user)
    return jsonify({'success': True, 'sso': account_status(user)})


@oidc_blueprint.route('/api/user/oidc/link-subject', methods=['POST'])
@access_required('admin')
def link_subject_api():
    data = request.get_json(silent=True) or {}
    try:
        target = db.session.get(User, int(data.get('user_id')))
    except (TypeError, ValueError):
        target = None
    if target is None:
        return jsonify({'success': False, 'errors': ['User not found.']}), 404
    issuer = str(data.get('issuer') or '').strip().rstrip('/') or get_config().get('issuer')
    error = link_identity(target, issuer, data.get('subject'))
    if error == 'already_linked':
        return jsonify({'success': False, 'errors': [ERROR_MESSAGES['already_linked']]}), 409
    if error:
        return jsonify({'success': False, 'errors': ['Issuer and subject are required.']}), 400
    _log_login_event('oidc_link', username=target.user, ok=True, status_code=200, window_s=0)
    logger.info('Admin linked SSO subject to user %s.', target.user)
    return jsonify({'success': True, 'sso': account_status(target)})
