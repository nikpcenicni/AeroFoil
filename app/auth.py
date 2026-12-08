from flask import Blueprint, render_template, redirect, url_for, request, jsonify, g, has_request_context
from flask_login import login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from app.db import *
from flask_login import LoginManager
from app.settings import load_settings, set_security_settings
from app.utils import lookup_geoip
from werkzeug.utils import secure_filename
from app import app_passwords
import hashlib
import hmac
import secrets
import datetime
from types import SimpleNamespace

import logging
import threading
import time

# Retrieve main logger
logger = logging.getLogger('main')

_recent_auth_log_lock = threading.Lock()
_recent_auth_log = {}
_auth_ip_state_lock = threading.Lock()
_auth_failed_attempts = {}
_auth_ip_lockouts = {}
_auth_failure_burst_lock = threading.Lock()
_auth_failure_burst = {}
_AUTH_FAILURE_BURST_WINDOW_S = 1.5
_admin_exists_cache_lock = threading.Lock()
_admin_exists_cache = {'value': None, 'ts': 0.0}
_ADMIN_EXISTS_CACHE_TTL_S = 30


MIN_PASSWORD_LENGTH = 8


def save_dir_key(username):
    """Key of a user's save-sync folder; compared case-insensitively for case-insensitive disks."""
    return secure_filename(str(username or '')).lower()


def username_conflicts(username, exclude_user_id=None):
    """True when the name, or the save folder it maps to, is already used by someone else."""
    name = str(username or '').strip()
    if not name:
        return False
    if app_passwords.is_app_password_login_name(name):
        return True
    key = save_dir_key(name)
    for other in User.query.with_entities(User.id, User.user).all():
        if exclude_user_id is not None and int(other.id) == int(exclude_user_id):
            continue
        if other.user == name or (key and save_dir_key(other.user) == key):
            return True
    return False


def _log_save_dir_collisions():
    seen = {}
    for user in User.query.with_entities(User.id, User.user).all():
        key = save_dir_key(user.user)
        if key:
            seen.setdefault(key, []).append(user.user)
    for key, names in seen.items():
        if len(names) > 1:
            logger.warning('Users %s share the save backup folder "%s"; rename all but one of them.',
                           ', '.join(names), key)


def password_policy_errors(password):
    if not password or len(str(password)) < MIN_PASSWORD_LENGTH:
        return [f'Password must be at least {MIN_PASSWORD_LENGTH} characters.']
    return []


def load_user_for_session(session_id):
    """Resolve a Flask-Login id of the form "<id>" or "<id>:<session_version>".

    A stale version means the session predates a credential change and is rejected.
    """
    raw_id, _, raw_version = str(session_id or '').partition(':')
    try:
        uid = int(raw_id)
        version = int(raw_version or 0)
    except (TypeError, ValueError):
        return None
    user = User.query.filter_by(id=uid).first()
    if user is None or int(getattr(user, 'session_version', 0) or 0) != version:
        return None
    return user


def bump_session_version(user):
    """Invalidate every existing session and remember-me cookie for this user."""
    user.session_version = int(getattr(user, 'session_version', 0) or 0) + 1


def refresh_own_session(user):
    """Keep the caller signed in after bumping their own session version."""
    try:
        if current_user.is_authenticated and int(current_user.id) == int(user.id):
            login_user(user)
    except Exception:
        pass


def safe_next_url(value):
    """Only allow same-origin relative paths as post-login targets."""
    from urllib.parse import urlparse
    text = str(value or '').strip()
    if not text.startswith('/') or text.startswith('//') or '\\' in text:
        return '/'
    parsed = urlparse(text)
    if parsed.scheme or parsed.netloc:
        return '/'
    return text


def _invalidate_admin_exists_cache():
    with _admin_exists_cache_lock:
        _admin_exists_cache['value'] = None
        _admin_exists_cache['ts'] = 0.0


def _auth_dedupe_allow(dedupe_key: str, window_s: int = 15) -> bool:
    now = time.time()
    key = str(dedupe_key or '')[:512]
    with _recent_auth_log_lock:
        last = _recent_auth_log.get(key) or 0
        if now - last < float(window_s):
            return False
        _recent_auth_log[key] = now
        if len(_recent_auth_log) > 5000:
            ordered = sorted(_recent_auth_log.items(), key=lambda kv: kv[1], reverse=True)
            _recent_auth_log.clear()
            for k, ts in ordered[:2000]:
                _recent_auth_log[k] = ts
    return True


def _to_bool(value, default=False):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ('1', 'true', 'yes', 'on'):
            return True
        if lowered in ('0', 'false', 'no', 'off'):
            return False
    return bool(default)


def _to_int(value, default=0, minimum=None, maximum=None):
    try:
        out = int(value)
    except Exception:
        out = int(default)
    if minimum is not None:
        out = max(int(minimum), out)
    if maximum is not None:
        out = min(int(maximum), out)
    return out


def _normalize_ip_entries(raw):
    if raw is None:
        return []
    if isinstance(raw, str):
        entries = [raw]
    elif isinstance(raw, (list, tuple, set)):
        entries = list(raw)
    else:
        entries = []

    out = []
    seen = set()
    for entry in entries:
        text = str(entry or '').strip()
        if not text:
            continue
        for segment in text.replace('\r', '\n').replace(',', '\n').split('\n'):
            candidate = str(segment or '').strip()
            if not candidate:
                continue
            key = candidate.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(candidate)
    return out


def _get_auth_protection_config(settings):
    security = (settings or {}).get('security', {}) or {}
    return {
        'lockout_enabled': _to_bool(security.get('auth_ip_lockout_enabled'), default=True),
        'threshold': _to_int(security.get('auth_ip_lockout_threshold'), default=5, minimum=1, maximum=1000),
        'window_s': _to_int(security.get('auth_ip_lockout_window_seconds'), default=600, minimum=10, maximum=86400),
        'duration_s': _to_int(security.get('auth_ip_lockout_duration_seconds'), default=1800, minimum=10, maximum=604800),
        'permanent_blacklist': _normalize_ip_entries(security.get('auth_permanent_ip_blacklist')),
    }


def _ip_matches_entry(ip_value, entry):
    try:
        import ipaddress
        target_ip = ipaddress.ip_address(str(ip_value or '').strip())
        token = str(entry or '').strip()
        if not token:
            return False
        if '/' in token:
            return target_ip in ipaddress.ip_network(token, strict=False)
        return target_ip == ipaddress.ip_address(token)
    except Exception:
        return False


def _is_permanently_blocked_ip(client_ip, config):
    if not client_ip:
        return False
    for entry in config.get('permanent_blacklist') or []:
        if _ip_matches_entry(client_ip, entry):
            return True
    return False


ACCOUNT_LOCKOUT_PREFIX = 'user:'


def _lockout_key(value):
    """Key for temporary lockouts: IPv6 clients are grouped by /64, accounts by name."""
    text = str(value or '').strip()
    if not text or text.startswith(ACCOUNT_LOCKOUT_PREFIX):
        return text
    try:
        import ipaddress
        ip = ipaddress.ip_address(text.strip('[]'))
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None:
                return str(ip.ipv4_mapped)
            return str(ipaddress.ip_network(f'{ip}/64', strict=False))
        return str(ip)
    except ValueError:
        return text


def _account_key(username):
    name = str(username or '').strip().lower()[:100]
    return f'{ACCOUNT_LOCKOUT_PREFIX}{name}' if name else ''


def _account_lockout_config(config):
    """Accounts lock after more failures than one IP, so a few typos never lock a user out."""
    out = dict(config or {})
    out['threshold'] = max(int(out.get('threshold') or 5) * 3, 10)
    return out


def _account_lockout_remaining_s(username):
    key = _account_key(username)
    return _temporary_lockout_remaining_s(key) if key else 0


def _record_failure_for(client_ip, username, config):
    """Count a failed sign-in against the client IP and the account name."""
    ip_triggered, _ = _record_auth_failure(client_ip, config)
    account = _account_key(username)
    account_triggered = False
    if account:
        account_triggered, _ = _record_auth_failure(account, _account_lockout_config(config))
    return ip_triggered or account_triggered


def _clear_failures_for(client_ip, username):
    _clear_auth_failures(client_ip)
    account = _account_key(username)
    if account:
        _clear_auth_failures(account)


def _temporary_lockout_remaining_s(client_ip):
    client_ip = _lockout_key(client_ip)
    if not client_ip:
        return 0
    now = time.time()
    with _auth_ip_state_lock:
        lockout_until = float(_auth_ip_lockouts.get(client_ip) or 0.0)
        if lockout_until <= now:
            _auth_ip_lockouts.pop(client_ip, None)
            return 0
        return int(max(1, round(lockout_until - now)))


def _is_ip_blocked(client_ip, config):
    if _is_permanently_blocked_ip(client_ip, config):
        return True, 'permanent', 0
    remaining_s = _temporary_lockout_remaining_s(client_ip)
    if remaining_s > 0:
        return True, 'temporary', remaining_s
    return False, None, 0


def _record_auth_failure(client_ip, config):
    client_ip = _lockout_key(client_ip)
    if not client_ip:
        return False, 0
    if not bool(config.get('lockout_enabled')):
        return False, 0

    threshold = int(config.get('threshold') or 5)
    window_s = int(config.get('window_s') or 600)
    duration_s = int(config.get('duration_s') or 1800)
    now = time.time()
    cutoff = now - float(window_s)
    lockout_triggered = False

    with _auth_ip_state_lock:
        attempts = [
            ts for ts in (_auth_failed_attempts.get(client_ip) or [])
            if float(ts) >= cutoff
        ]
        attempts.append(now)
        # Bound per-IP attempt history.
        attempts = attempts[-max(threshold * 4, threshold):]
        _auth_failed_attempts[client_ip] = attempts
        if len(attempts) >= threshold:
            _auth_ip_lockouts[client_ip] = now + float(duration_s)
            lockout_triggered = True

        # Bound global structures.
        if len(_auth_failed_attempts) > 5000:
            ordered = sorted(
                _auth_failed_attempts.items(),
                key=lambda kv: (kv[1][-1] if kv[1] else 0),
                reverse=True
            )
            _auth_failed_attempts.clear()
            for key, value in ordered[:2000]:
                _auth_failed_attempts[key] = value
        if len(_auth_ip_lockouts) > 5000:
            active = {
                key: until for key, until in _auth_ip_lockouts.items()
                if float(until or 0) > now
            }
            ordered = sorted(active.items(), key=lambda kv: kv[1], reverse=True)
            _auth_ip_lockouts.clear()
            for key, value in ordered[:2000]:
                _auth_ip_lockouts[key] = value

    return lockout_triggered, int(duration_s)


def _clear_auth_failures(client_ip):
    client_ip = _lockout_key(client_ip)
    if not client_ip:
        return
    with _auth_ip_state_lock:
        _auth_failed_attempts.pop(client_ip, None)
        _auth_ip_lockouts.pop(client_ip, None)


def _should_count_failure(client_ip, username=None, password=None):
    """Collapse duplicate failed auth checks for the same credential burst.

    Some clients probe multiple endpoints in parallel with identical bad creds.
    Count that as a single failed attempt for lockout purposes.
    """
    ip = str(client_ip or '').strip()
    if not ip:
        return True
    uname = str(username or '').strip().lower()
    secret = str(password or '')
    digest = hashlib.sha256(f"{uname}\x00{secret}".encode('utf-8', errors='ignore')).hexdigest()
    key = f"{ip}|{digest}"
    now = time.time()
    with _auth_failure_burst_lock:
        last = float(_auth_failure_burst.get(key) or 0.0)
        if (now - last) < float(_AUTH_FAILURE_BURST_WINDOW_S):
            return False
        _auth_failure_burst[key] = now
        if len(_auth_failure_burst) > 20000:
            cutoff = now - float(_AUTH_FAILURE_BURST_WINDOW_S) * 4.0
            keep = {
                k: ts for k, ts in _auth_failure_burst.items()
                if float(ts) >= cutoff
            }
            if len(keep) > 10000:
                ordered = sorted(keep.items(), key=lambda kv: kv[1], reverse=True)[:10000]
                keep = {k: v for k, v in ordered}
            _auth_failure_burst.clear()
            _auth_failure_burst.update(keep)
    return True


def _get_active_lockouts_snapshot():
    settings = {}
    try:
        settings = load_settings()
    except Exception:
        settings = {}
    config = _get_auth_protection_config(settings)
    window_s = int(config.get('window_s') or 600)
    now = time.time()

    items = []
    with _auth_ip_state_lock:
        expired_ips = [
            ip for ip, until in _auth_ip_lockouts.items()
            if float(until or 0) <= now
        ]
        for ip in expired_ips:
            _auth_ip_lockouts.pop(ip, None)

        for ip, until in _auth_ip_lockouts.items():
            remaining = int(max(1, round(float(until or 0) - now)))
            attempts = [
                ts for ts in (_auth_failed_attempts.get(ip) or [])
                if float(ts) >= (now - float(window_s))
            ]
            _auth_failed_attempts[ip] = attempts
            last_failed_at = int(max(attempts)) if attempts else None
            items.append({
                'ip': str(ip),
                'remaining_seconds': remaining,
                'locked_until': int(float(until or 0)),
                'failed_attempts_recent': len(attempts),
                'last_failed_at': last_failed_at,
                'window_seconds': window_s,
            })

    items.sort(key=lambda item: int(item.get('remaining_seconds') or 0), reverse=True)
    return items


def _unlock_ip_lockout(ip_value):
    ip = str(ip_value or '').strip()
    if not ip:
        return False
    removed = False
    with _auth_ip_state_lock:
        if _auth_ip_lockouts.pop(ip, None) is not None:
            removed = True
        if _auth_failed_attempts.pop(ip, None) is not None:
            removed = True
    return removed


def _unlock_all_ip_lockouts():
    with _auth_ip_state_lock:
        removed = len(_auth_ip_lockouts)
        _auth_ip_lockouts.clear()
        _auth_failed_attempts.clear()
    return int(removed)


def _log_login_event(kind: str, username: str = None, ok: bool = None, status_code: int = None, window_s: int = 10):
    try:
        settings = {}
        try:
            settings = load_settings()
        except Exception:
            settings = {}
        remote = _effective_client_ip(settings)
        ua = request.headers.get('User-Agent')
        geo = {}
        try:
            if remote and not _is_private_ip(remote):
                geo = lookup_geoip(remote) or {}
        except Exception:
            geo = {}

        # Dedupe noisy auth failures (scanners, repeated retries).
        dedupe_key = f"{kind}|{(username or '').strip()}|{remote}|{ua}"[:512]
        if window_s and not _auth_dedupe_allow(dedupe_key, window_s=window_s):
            return

        add_access_event(
            kind=kind,
            user=(username or '').strip() or None,
            remote_addr=remote,
            user_agent=ua,
            country=geo.get('country'),
            country_code=geo.get('country_code'),
            region=geo.get('region'),
            city=geo.get('city'),
            latitude=geo.get('latitude'),
            longitude=geo.get('longitude'),
            ok=bool(ok) if ok is not None else None,
            status_code=(
                int(status_code)
                if status_code is not None
                else (200 if ok else 401)
            ),
        )
    except Exception:
        # Avoid breaking auth flow on logging failures.
        try:
            logger.exception('Failed to log login event')
        except Exception:
            pass

def admin_account_created():
    # Setup mode is active until at least one admin user exists.
    # If setup was explicitly completed, do not fall back into setup mode.
    try:
        settings = load_settings()
        if _setup_complete(settings):
            return True
    except Exception:
        pass

    try:
        now = time.time()
        with _admin_exists_cache_lock:
            cached_value = _admin_exists_cache.get('value')
            cached_ts = float(_admin_exists_cache.get('ts') or 0.0)
            if cached_value is not None and (now - cached_ts) < float(_ADMIN_EXISTS_CACHE_TTL_S):
                return bool(cached_value)

        exists = User.query.filter_by(admin_access=True).count() > 0
        with _admin_exists_cache_lock:
            _admin_exists_cache['value'] = bool(exists)
            _admin_exists_cache['ts'] = time.time()
        return bool(exists)
    except Exception:
        return False


def _setup_complete(settings: dict) -> bool:
    try:
        return bool((settings or {}).get('security', {}).get('setup_complete', False))
    except Exception:
        return False


def _bootstrap_private_only(settings: dict) -> bool:
    try:
        return bool((settings or {}).get('security', {}).get('bootstrap_private_networks_only', True))
    except Exception:
        return True


def _trusted_proxies(settings: dict):
    try:
        return list((settings or {}).get('security', {}).get('trusted_proxies') or [])
    except Exception:
        return []


def _trust_proxy_headers(settings: dict) -> bool:
    try:
        return bool((settings or {}).get('security', {}).get('trust_proxy_headers', False))
    except Exception:
        return False


def _peer_ip() -> str:
    return (request.remote_addr or '').strip()


def _parse_ip_for_match(value):
    try:
        import ipaddress
        text = str(value or '').strip()
        if not text:
            return None
        # Accept bracketed literals from some proxy/server representations.
        if text.startswith('[') and text.endswith(']'):
            text = text[1:-1].strip()
        ip = ipaddress.ip_address(text)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except Exception:
        return None


def _normalize_ip_text(value: str) -> str:
    ip = _parse_ip_for_match(value)
    if ip is None:
        return ''
    return str(ip)


def _is_ip_in_trusted_proxy_ranges(ip_value: str, settings: dict) -> bool:
    try:
        import ipaddress
        ip_obj = _parse_ip_for_match(ip_value)
        if ip_obj is None:
            return False
        entries = _trusted_proxies(settings)
        if not entries:
            return False
        for entry in entries:
            entry = str(entry).strip()
            if not entry:
                continue
            try:
                if '/' in entry:
                    if ip_obj in ipaddress.ip_network(entry, strict=False):
                        return True
                else:
                    entry_ip = _parse_ip_for_match(entry)
                    if entry_ip is not None and ip_obj == entry_ip:
                        return True
            except Exception:
                continue
        return False
    except Exception:
        return False


def _parse_ip_header_list(value: str):
    out = []
    seen = set()
    for raw in str(value or '').split(','):
        normalized = _normalize_ip_text(raw)
        if not normalized:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        out.append(normalized)
    return out


def _peer_is_trusted_proxy(settings: dict) -> bool:
    try:
        peer = _peer_ip()
        if not peer:
            return False
        return _is_ip_in_trusted_proxy_ranges(peer, settings)
    except Exception:
        return False


_FORWARDING_HEADERS = ('X-Forwarded-For', 'X-Real-IP', 'Forwarded', 'CF-Connecting-IP',
                       'True-Client-IP', 'X-Forwarded-Host', 'X-Forwarded-Proto')
_proxy_warning_lock = threading.Lock()
_proxy_warning = {}


def _note_untrusted_forwarding(settings):
    """Remember forwarding headers from a peer that is not a trusted proxy.

    Behind an unconfigured proxy every client looks like the proxy, which breaks
    per-client lockouts and country rules, so admins are warned in Settings.
    """
    try:
        header = next((name for name in _FORWARDING_HEADERS if request.headers.get(name)), None)
        if not header:
            return
        if _trust_proxy_headers(settings) and _peer_is_trusted_proxy(settings):
            return
        peer = _peer_ip()
        with _proxy_warning_lock:
            first = not _proxy_warning
            _proxy_warning.update({
                'peer': peer,
                'header': header,
                'last_seen': int(time.time()),
                'trust_proxy_headers': _trust_proxy_headers(settings),
            })
        if first:
            logger.warning(
                'Ignoring %s from %s because it is not a trusted proxy. If AeroFoil runs behind this proxy, '
                'add it to security.trusted_proxies and enable trust_proxy_headers.', header, peer,
            )
    except Exception:
        pass


def get_proxy_trust_warning():
    with _proxy_warning_lock:
        return dict(_proxy_warning) if _proxy_warning else None


def _effective_client_ip(settings: dict) -> str:
    """Return client IP, trusting proxy headers only from configured proxies."""
    _note_untrusted_forwarding(settings)
    peer = _peer_ip()
    xff = (request.headers.get('X-Forwarded-For') or '').strip()
    if xff and _trust_proxy_headers(settings) and _peer_is_trusted_proxy(settings):
        # Prefer the right-most non-trusted IP from XFF chain.
        # This is resilient to multi-proxy append behavior and odd ordering.
        xff_chain = _parse_ip_header_list(xff)
        while xff_chain and _is_ip_in_trusted_proxy_ranges(xff_chain[-1], settings):
            xff_chain.pop()
        candidate = xff_chain[-1] if xff_chain else ''
        if candidate:
            return candidate
        # Fallback for proxy stacks that only set one real-client header.
        for header_name in ('CF-Connecting-IP', 'True-Client-IP', 'X-Real-IP'):
            header_value = _normalize_ip_text(request.headers.get(header_name) or '')
            if header_value and not _is_ip_in_trusted_proxy_ranges(header_value, settings):
                return header_value
    return peer


def _is_private_ip(value: str) -> bool:
    try:
        import ipaddress
        if not value:
            return False
        ip = ipaddress.ip_address(value)
        return bool(ip.is_private or ip.is_loopback)
    except Exception:
        return False


def _bootstrap_request_allowed(settings: dict) -> bool:
    """Bootstrap is only allowed from private networks.

    If a reverse proxy is used (X-Forwarded-For present), require explicit proxy trust config.
    """
    peer = _peer_ip()
    xff = (request.headers.get('X-Forwarded-For') or '').strip()
    forwarded = any(
        (request.headers.get(name) or '').strip()
        for name in ('X-Forwarded-For', 'X-Real-IP', 'Forwarded', 'CF-Connecting-IP',
                     'True-Client-IP', 'X-Forwarded-Host')
    )

    if forwarded:
        # Don't trust forwarding headers unless explicitly configured and the peer is trusted.
        if not _trust_proxy_headers(settings) or not _peer_is_trusted_proxy(settings):
            return False
        client = _effective_client_ip(settings)
        return _is_private_ip(client)

    # Direct connection.
    return _is_private_ip(peer)


def _render_setup_required(reason: str = ''):
    peer = _peer_ip()
    xff = (request.headers.get('X-Forwarded-For') or '').strip()
    return render_template(
        'setup_required.html',
        title='Setup required',
        reason=reason,
        peer_addr=peer,
        x_forwarded_for=xff,
    ), 403

def unauthorized_json():
    response = login_manager.unauthorized()
    resp = {
        'success': False,
        'status_code': response.status_code,
        'location': response.location
    }
    return jsonify(resp)

def access_required(access: str):
    def _access_required(f):
        @wraps(f)
        def decorated_view(*args, **kwargs):
            if not admin_account_created():
                # Setup mode: do NOT disable auth globally.
                # Optionally allow bootstrap only from private networks.
                _app_settings = {}
                try:
                    _app_settings = load_settings()
                except Exception:
                    _app_settings = {}

                if _setup_complete(_app_settings):
                    # Safety latch: don't ever re-enter setup mode automatically.
                    return 'Forbidden', 403

                setup_allow = (access == 'admin' and request.path in ('/users', '/api/user/signup'))
                if _bootstrap_private_only(_app_settings) and not _bootstrap_request_allowed(_app_settings):
                    # Show a friendly page to non-private clients during setup.
                    if request.path.startswith('/api/'):
                        return jsonify({'success': False, 'error': 'Forbidden'}), 403
                    reason = 'Access denied from this network during initial setup.'
                    if request.headers.get('X-Forwarded-For'):
                        reason = reason + ' Reverse proxy detected; configure security.trusted_proxies and enable security.trust_proxy_headers.'
                    return _render_setup_required(reason)

                if setup_allow:
                    return f(*args, **kwargs)

                if request.path.startswith('/api/'):
                    return jsonify({'success': False, 'error': 'Setup required: create the first admin user at /users.'}), 403
                return redirect('/users')

            if not current_user.is_authenticated:
                # return unauthorized_json()
                return login_manager.unauthorized()

            if not current_user.has_access(access):
                return 'Forbidden', 403
            return f(*args, **kwargs)
        return decorated_view
    return _access_required


def roles_required(roles: list, require_all=False):
    def _roles_required(f):
        @wraps(f)
        def decorated_view(*args, **kwargs):
            if not roles:
                raise ValueError('Empty list used when requiring a role.')
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
            if require_all and not all(current_user.has_role(role) for role in roles):
                return 'Forbidden', 403
            elif not require_all and not any(current_user.has_role(role) for role in roles):
                return 'Forbidden', 403
            return f(*args, **kwargs)

        return decorated_view

    return _roles_required

# One message for unknown users and wrong passwords so shop clients cannot enumerate accounts.
GENERIC_CREDENTIALS_ERROR = 'Invalid username or password.'


def _remember_basic_auth_result(result):
    try:
        if has_request_context():
            g._basic_auth_result = result
    except Exception:
        pass
    return result


def verified_basic_auth_user():
    """The account whose Basic credentials were verified in this request, or None."""
    result = g.get('_basic_auth_result') if has_request_context() else None
    if result and result.get('ok'):
        return result.get('user')
    return None


def basic_auth_frozen_user():
    """The account whose password was correct but which is frozen, or None."""
    result = g.get('_basic_auth_result') if has_request_context() else None
    if result and result.get('reason') == 'frozen':
        return result.get('user')
    return None


def _auth_result(ok=False, user=None, credential=None, error='', status=401, reason=''):
    return {
        'ok': bool(ok),
        'user': user,
        'credential': credential,
        'error': error,
        'status': int(status),
        'reason': reason,
        'is_admin': bool(ok and user is not None and user.has_admin_access()),
    }


def _local_basic_auth_disabled():
    try:
        from app import oidc
        return oidc.local_basic_auth_disabled()
    except Exception:
        return False


def authenticate_basic_credentials(username, password, required_scope='shop'):
    """Check HTTP Basic credentials against app passwords, then local passwords.

    Pure credential check: no IP lockout or event logging (see authenticate_basic_request).
    `required_scope` only restricts app passwords; account flags are checked by callers
    that need more than shop access.
    """
    username = str(username or '')
    password = str(password or '')

    credential = app_passwords.find_by_login_name(username)
    if credential is not None:
        owner = credential.user
        if not app_passwords.verify_secret(credential, password):
            return _auth_result(credential=credential, user=owner, status=401, reason='bad_password',
                                error=GENERIC_CREDENTIALS_ERROR)
        if credential.revoked_at is not None:
            return _auth_result(credential=credential, user=owner, status=401, reason='revoked',
                                error='This app password has been revoked.')
        if app_passwords.is_expired(credential):
            return _auth_result(credential=credential, user=owner, status=401, reason='expired',
                                error='This app password has expired.')
        if owner is None:
            return _auth_result(credential=credential, status=401, reason='unknown_user',
                                error=GENERIC_CREDENTIALS_ERROR)
        user = owner
    else:
        user = User.query.filter_by(user=username).first()
        if user is None:
            # Constant-ish time for unknown names; the result is ignored.
            app_passwords.verify_secret(None, password)
            return _auth_result(status=401, reason='unknown_user', error=GENERIC_CREDENTIALS_ERROR)
        if str(getattr(user, 'auth_source', 'local') or 'local') != 'local':
            return _auth_result(user=user, status=401, reason='local_disabled',
                                error='This account signs in with single sign-on. Use an app password.')
        if _local_basic_auth_disabled():
            return _auth_result(user=user, status=401, reason='local_disabled',
                                error='Account passwords are disabled for shop clients. Use an app password.')
        if not check_password_hash(user.password, password):
            return _auth_result(user=user, status=401, reason='bad_password',
                                error=GENERIC_CREDENTIALS_ERROR)

    if getattr(user, 'frozen', False):
        message = (getattr(user, 'frozen_message', None) or '').strip()
        return _auth_result(user=user, credential=credential, status=403, reason='frozen',
                            error=message if message else 'Account is frozen.')

    if not user.has_shop_access():
        return _auth_result(user=user, credential=credential, status=403, reason='no_access',
                            error=f'User "{user.user}" does not have access to the shop.')

    if credential is not None and required_scope and required_scope not in credential.scope_list():
        return _auth_result(user=user, credential=credential, status=403, reason='scope',
                            error=f'This app password is not allowed to use {required_scope}.')

    return _auth_result(ok=True, user=user, credential=credential, status=200, reason='ok')


# Failures that indicate a guessed or wrong secret and therefore count toward IP lockout.
# Revoked/expired credentials had the right secret, so a stale device does not lock out its network.
_LOCKOUT_COUNTED_REASONS = ('unknown_user', 'bad_password', 'local_disabled')


def authenticate_basic_request(request, required_scope='shop', event_prefix='shop_auth'):
    """Authenticate a request's Basic credentials with IP lockout and auth event logging."""
    settings = {}
    try:
        settings = load_settings()
    except Exception:
        settings = {}
    auth_config = _get_auth_protection_config(settings)
    client_ip = _effective_client_ip(settings)

    blocked, block_reason, remaining_s = _is_ip_blocked(client_ip, auth_config)
    if blocked:
        if block_reason == 'permanent':
            _log_login_event(f'{event_prefix}_blocked_permanent_ip', username=None, ok=False, status_code=403, window_s=30)
            return _auth_result(status=403, reason='blocked', error='Access blocked for this client IP.')
        _log_login_event(f'{event_prefix}_blocked_temporary_ip', username=None, ok=False, status_code=429, window_s=15)
        return _auth_result(status=429, reason='blocked',
                            error=f'Too many failed attempts from this client IP. Try again in {int(remaining_s)}s.')

    auth = request.authorization
    if auth is None:
        _log_login_event(f'{event_prefix}_missing', username=None, ok=False, status_code=401, window_s=30)
        return _auth_result(status=401, reason='missing', error='Shop requires authentication.')

    username = auth.username
    password = auth.password
    account_remaining_s = _account_lockout_remaining_s(username)
    if account_remaining_s > 0:
        _log_login_event(f'{event_prefix}_blocked_account', username=username, ok=False, status_code=429, window_s=15)
        return _auth_result(status=429, reason='blocked',
                            error=f'Too many failed attempts for this account. Try again in {int(account_remaining_s)}s.')
    result = authenticate_basic_credentials(username, password, required_scope=required_scope)
    credential = result['credential']
    owner = result['user']
    log_name = owner.user if owner is not None else username
    suffix = '_app_password' if credential is not None else ''

    if result['ok']:
        _clear_failures_for(client_ip, username)
        if credential is not None:
            app_passwords.record_use(credential, remote_addr=client_ip)
        # Basic auth may be sent on every request; dedupe to avoid log spam.
        _log_login_event(f'{event_prefix}_success{suffix}', username=log_name, ok=True, status_code=200, window_s=60)
        return result

    reason = result['reason']
    if reason in ('frozen', 'no_access', 'scope'):
        kind = f'{event_prefix}_denied_{reason}{suffix}'
        _log_login_event(kind, username=log_name, ok=False, status_code=result['status'], window_s=60)
        return result

    _log_login_event(f'{event_prefix}_failed_{reason}{suffix}', username=log_name, ok=False,
                     status_code=result['status'], window_s=30)
    if reason in _LOCKOUT_COUNTED_REASONS and _should_count_failure(client_ip, username=username, password=password):
        lockout_triggered = _record_failure_for(client_ip, username, auth_config)
        if lockout_triggered:
            _log_login_event(f'{event_prefix}_lockout_activated', username=log_name, ok=False, status_code=429, window_s=10)
    return result


def basic_auth(request):
    result = _remember_basic_auth_result(
        authenticate_basic_request(request, required_scope='shop', event_prefix='shop_auth')
    )
    return result['ok'], ('' if result['ok'] else result['error']), result['is_admin']

auth_blueprint = Blueprint('auth', __name__)

login_manager = LoginManager()
login_manager.login_view = 'auth.login'

def normalize_max_rating(value):
    """Coerce an incoming max_rating to a valid ESRB age int, or None.

    None / blank means unrestricted. Unknown values fall back to None.
    """
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    try:
        rating = int(value)
    except (TypeError, ValueError):
        return None
    return rating if rating in ESRB_VALID_AGES else None


def create_or_update_user(username, password, admin_access=False, shop_access=False, backup_access=False, cheat_access=True, max_rating=None):
    """
    Create a new user or update an existing user with the given credentials and access rights.
    """
    max_rating = normalize_max_rating(max_rating)
    user = User.query.filter_by(user=username).first()
    if user:
        logger.info(f'Updating existing user {username}')
        user.admin_access = admin_access
        user.shop_access = shop_access
        user.backup_access = backup_access
        user.cheat_access = cheat_access
        user.max_rating = max_rating
        if getattr(user, 'frozen', False) and admin_access:
            user.frozen = False
            user.frozen_message = None
        if not check_password_hash(user.password, password):
            user.password = generate_password_hash(password, method='scrypt')
            bump_session_version(user)
    else:
        if username_conflicts(username):
            logger.error(f'Error creating user {username}, the name or its save folder is already in use')
            return
        logger.info(f'Creating new user {username}')
        new_user = User(user=username, password=generate_password_hash(password, method='scrypt'), admin_access=admin_access, shop_access=shop_access, backup_access=backup_access, cheat_access=cheat_access, max_rating=max_rating)
        db.session.add(new_user)
    db.session.commit()
    _invalidate_admin_exists_cache()

def init_user_from_environment(environment_name, admin=False):
    """
    allow to init some user from environment variable to init some users without using the UI
    """
    username = os.getenv(environment_name + '_NAME')
    password = os.getenv(environment_name + '_PASSWORD')
    if username and password and password_policy_errors(password):
        logger.warning(f'{environment_name}_PASSWORD is shorter than {MIN_PASSWORD_LENGTH} characters; use a longer password.')
    if username and password:
        if admin:
            logger.info('Initializing an admin user from environment variable...')
            admin_access = True
            shop_access = True
            backup_access = True
            cheat_access = True
        else:
            logger.info('Initializing a regular user from environment variable...')
            admin_access = False
            shop_access = True
            backup_access = False
            cheat_access = True

        if not admin:
            existing_admin = admin_account_created()
            if not existing_admin and not admin_access:
                logger.error(f'Error creating user {username}, first account created must be admin')
                return

        create_or_update_user(username, password, admin_access, shop_access, backup_access, cheat_access)

def init_users(app):
    with app.app_context():
        # init users from ENV
        if os.environ.get('USER_ADMIN_NAME') is not None:
            init_user_from_environment(environment_name="USER_ADMIN", admin=True)
        if os.environ.get('USER_GUEST_NAME') is not None:
            init_user_from_environment(environment_name="USER_GUEST", admin=False)
        if not admin_account_created():
            get_setup_token()
        else:
            clear_setup_token()
        _log_save_dir_collisions()


# --- First-admin setup token --------------------------------------------------
# While no admin exists, creating the first admin requires a one-time token that
# is printed in the server log and written to config/setup-token.txt. This stops
# anyone who can reach a fresh install from claiming it, including behind a proxy
# that hides the client's address.
_setup_token_lock = threading.Lock()
_setup_token = {'value': None}


def _setup_token_path():
    return os.path.join(CONFIG_DIR, 'setup-token.txt')


def get_setup_token():
    with _setup_token_lock:
        if _setup_token['value']:
            return _setup_token['value']
        token = secrets.token_urlsafe(18)
        _setup_token['value'] = token
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            path = _setup_token_path()
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as handle:
                handle.write(token + '\n')
        except OSError as e:
            logger.warning(f'Could not write the setup token file: {e}')
        logger.warning('No admin account exists. Setup token for creating the first admin: %s', token)
        return token


def clear_setup_token():
    with _setup_token_lock:
        _setup_token['value'] = None
        try:
            os.remove(_setup_token_path())
        except OSError:
            pass


def setup_token_valid(candidate):
    expected = get_setup_token()
    return bool(candidate) and hmac.compare_digest(str(candidate).strip(), expected)

@auth_blueprint.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        next_url = safe_next_url(request.args.get('next', ''))
        if current_user.is_authenticated:
            return redirect(next_url)
        if not admin_account_created():
            app_settings = {}
            try:
                app_settings = load_settings()
            except Exception:
                app_settings = {}

            if _bootstrap_private_only(app_settings) and not _bootstrap_request_allowed(app_settings):
                reason = 'Access denied from this network during initial setup.'
                return _render_setup_required(reason)
            return redirect(url_for('users_page'))
        from app import oidc
        return render_template('login.html', title='Login', **oidc.login_page_context())
        
    # login code goes here
    username = request.form.get('user')
    password = request.form.get('password')
    remember = bool(request.form.get('remember'))
    next_url = safe_next_url(request.form.get('next', ''))
    settings = {}
    try:
        settings = load_settings()
    except Exception:
        settings = {}
    auth_config = _get_auth_protection_config(settings)
    client_ip = _effective_client_ip(settings)

    blocked, block_reason, remaining_s = _is_ip_blocked(client_ip, auth_config)
    if blocked:
        if block_reason == 'permanent':
            logger.warning(f'Blocked web login from permanently blacklisted IP {client_ip}')
            _log_login_event('login_blocked_permanent_ip', username=username, ok=False, status_code=403, window_s=15)
        else:
            logger.warning(f'Blocked web login from temporarily locked IP {client_ip}, remaining {remaining_s}s')
            _log_login_event('login_blocked_temporary_ip', username=username, ok=False, status_code=429, window_s=10)
        return redirect(url_for('auth.login'))

    if _account_lockout_remaining_s(username) > 0:
        logger.warning(f'Blocked web login for temporarily locked account {username}')
        _log_login_event('login_blocked_account', username=username, ok=False, status_code=429, window_s=10)
        return redirect(url_for('auth.login'))

    user = User.query.filter_by(user=username).first()

    # check if the user actually exists
    # take the user-supplied password, hash it, and compare it to the hashed password in the database
    if not user:
        logger.warning(f'Incorrect login for user {username}')
        _log_login_event('login_failed_unknown_user', username=username, ok=False, status_code=401, window_s=15)
        if _should_count_failure(client_ip, username=username, password=password):
            lockout_triggered = _record_failure_for(client_ip, username, auth_config)
            if lockout_triggered:
                _log_login_event('login_lockout_activated', username=username, ok=False, status_code=429, window_s=10)
        return redirect(url_for('auth.login')) # if the user doesn't exist or password is wrong, reload the page

    # take the user-supplied password, hash it, and compare it to the hashed password in the database
    if not check_password_hash(user.password, password):
        logger.warning(f'Incorrect login for user {username}')
        _log_login_event('login_failed_bad_password', username=username, ok=False, status_code=401, window_s=15)
        if _should_count_failure(client_ip, username=username, password=password):
            lockout_triggered = _record_failure_for(client_ip, username, auth_config)
            if lockout_triggered:
                _log_login_event('login_lockout_activated', username=username, ok=False, status_code=429, window_s=10)
        return redirect(url_for('auth.login'))

    if getattr(user, 'frozen', False):
        logger.warning(f'Blocked login for frozen user {username}')
        _log_login_event('login_denied_frozen', username=username, ok=False, status_code=403, window_s=30)
        return redirect(url_for('auth.login'))

    if str(getattr(user, 'auth_source', 'local') or 'local') != 'local':
        logger.warning(f'Blocked password login for SSO user {username}')
        _log_login_event('login_denied_sso_account', username=username, ok=False, status_code=403, window_s=30)
        return redirect(url_for('auth.login'))

    from app import oidc
    if oidc.local_login_restricted() and not bool(getattr(user, 'admin_access', False)):
        logger.warning(f'Blocked password login for {username}: local login is limited to admins')
        _log_login_event('login_denied_local_disabled', username=username, ok=False, status_code=403, window_s=30)
        return redirect(url_for('auth.login'))

    # if the above check passes, then we know the user has the right credentials
    logger.info(f'Sucessfull login for user {username}')
    _clear_failures_for(client_ip, username)
    login_user(user, remember=remember)
    _log_login_event('login_success', username=username, ok=True, status_code=200, window_s=0)

    return redirect(next_url)

@auth_blueprint.route('/profile')
@login_required
def profile():
    return render_template('profile.html', title='Profile')

@auth_blueprint.route('/api/users')
@access_required('admin')
def get_users():
    all_users = [
        dict(db_user._mapping)
        for db_user in db.session.query(
            User.id,
            User.user,
            User.admin_access,
            User.shop_access,
            User.backup_access,
            User.cheat_access,
            User.frozen,
            User.frozen_message,
            User.max_rating,
            User.client_uid,
            User.last_login_at,
            User.last_login_ip,
            User.last_login_country,
            User.last_login_country_code,
            User.auth_source,
            User.oidc_subject,
            User.last_sso_login_at,
        ).all()
    ]
    try:
        from app import oidc
        oidc_cfg = oidc.get_config()
        sso_available = oidc.is_configured(oidc_cfg)
    except Exception:
        oidc, oidc_cfg, sso_available = None, {}, False
    try:
        app_password_counts = app_passwords.count_active_by_user()
    except Exception:
        app_password_counts = {}
    for item in all_users:
        ts = item.get('last_login_at')
        if ts:
            try:
                item['last_login_at'] = int(ts.timestamp())
            except Exception:
                item['last_login_at'] = None
        item['last_login_country'] = item.get('last_login_country') or ''
        item['last_login_country_code'] = item.get('last_login_country_code') or ''
        item['auth_source'] = item.get('auth_source') or 'local'
        item['app_password_count'] = int(app_password_counts.get(item.get('id'), 0))
        item['oidc_linked'] = bool(item.get('oidc_subject'))
        item['oidc_subject'] = item.get('oidc_subject') or ''
        sso_ts = item.get('last_sso_login_at')
        item['last_sso_login_at'] = int(sso_ts.replace(tzinfo=datetime.timezone.utc).timestamp()) if sso_ts else None
        item['sso_managed_flags'] = (
            oidc.managed_flags(oidc_cfg, SimpleNamespace(oidc_subject=item['oidc_subject']))
            if sso_available else []
        )
    return jsonify(all_users)


@auth_blueprint.route('/api/admin/user-history/<int:user_id>')
@access_required('admin')
def get_user_history(user_id):
    user = User.query.filter_by(id=user_id).first()
    if not user:
        return jsonify({'success': False, 'error': 'User not found.', 'history': []}), 404

    limit = request.args.get('limit', 100)
    try:
        limit = int(limit)
    except Exception:
        limit = 100
    limit = max(1, min(limit, 500))

    try:
        history = get_access_events(limit=limit, kinds=['transfer'], user=user.user)
    except Exception as e:
        logger.error(f'Failed to load history for user {user.user}: {e}')
        return jsonify({'success': False, 'error': 'Failed to load user history.', 'history': []}), 500

    title_ids = sorted({str(item.get('title_id') or '').strip().upper() for item in history if item.get('title_id')})
    title_names = {}
    if title_ids:
        try:
            from app import titles
            with titles.titledb_session() as titledb_loaded:
                if titledb_loaded:
                    for title_id in title_ids:
                        try:
                            info = titles.get_game_info(title_id) or {}
                            if info.get('name'):
                                title_names[title_id] = info.get('name')
                        except Exception:
                            continue
        except Exception:
            title_names = {}

    ip_set = set()
    title_set = set()
    total_bytes = 0
    for item in history:
        title_id = str(item.get('title_id') or '').strip().upper()
        if title_id:
            item['title_id'] = title_id
            title_set.add(title_id)
            if title_id in title_names:
                item['title_name'] = title_names[title_id]
        remote_addr = str(item.get('remote_addr') or '').strip()
        if remote_addr:
            ip_set.add(remote_addr)
        try:
            total_bytes += max(0, int(item.get('bytes_sent') or 0))
        except Exception:
            pass

    return jsonify({
        'success': True,
        'user': {
            'id': user.id,
            'user': user.user,
        },
        'history': history,
        'summary': {
            'downloads': len(history),
            'unique_titles': len(title_set),
            'unique_ips': len(ip_set),
            'total_bytes': total_bytes,
        }
    })


@auth_blueprint.route('/api/auth/lockouts', methods=['GET'])
@access_required('admin')
def get_auth_lockouts():
    try:
        items = _get_active_lockouts_snapshot()
        return jsonify({
            'success': True,
            'items': items,
            'count': len(items),
            'timestamp': int(time.time()),
        })
    except Exception as e:
        logger.error(f'Failed to list auth lockouts: {e}')
        return jsonify({'success': False, 'error': 'Failed to list auth lockouts.'}), 500


@auth_blueprint.route('/api/auth/lockouts/unlock', methods=['POST'])
@access_required('admin')
def unlock_auth_lockout():
    data = request.json or {}
    ip = str(data.get('ip') or '').strip()
    if not ip:
        return jsonify({'success': False, 'error': 'Missing ip.'}), 400
    removed = _unlock_ip_lockout(ip)
    logger.info(f'Auth lockout unlock requested for {ip}: removed={removed}')
    return jsonify({'success': True, 'ip': ip, 'removed': bool(removed)})


@auth_blueprint.route('/api/auth/lockouts/unlock-all', methods=['POST'])
@access_required('admin')
def unlock_all_auth_lockouts():
    removed = _unlock_all_ip_lockouts()
    logger.info(f'Auth lockout unlock-all requested: removed={removed}')
    return jsonify({'success': True, 'removed': int(removed)})


@auth_blueprint.route('/api/user/freeze', methods=['PATCH'])
@login_required
@access_required('admin')
def freeze_user():
    success = True
    errors = []
    data = request.json or {}
    user_id = data.get('user_id')
    frozen = data.get('frozen')
    message = (data.get('message') or '').strip()

    if not user_id:
        errors.append('Missing user id.')
    if frozen is None:
        errors.append('Missing frozen state.')

    user = User.query.filter_by(id=user_id).first() if not errors else None
    if not user:
        errors.append('User not found.')

    if errors:
        success = False
    else:
        user.frozen = bool(frozen)
        user.frozen_message = message if user.frozen else None
        if user.frozen:
            bump_session_version(user)
        db.session.commit()
        logger.info(f"Updated frozen state for user {user.id} ({user.user}): {user.frozen}")

    return jsonify({'success': success, 'errors': errors})

@auth_blueprint.route('/api/user', methods=['DELETE'])
@login_required
@access_required('admin')
def delete_user():
    data = request.json or {}
    user_id = data.get('user_id')
    if not user_id:
        return jsonify({'success': False, 'error': 'Missing user_id.'}), 400

    user = User.query.filter_by(id=user_id).first()
    if not user:
        return jsonify({'success': False, 'error': 'User not found.'}), 404

    # Prevent accidentally removing the last admin account.
    if bool(getattr(user, 'admin_access', False)):
        admin_count = User.query.filter_by(admin_access=True).count()
        if admin_count <= 1:
            return jsonify({'success': False, 'error': 'Cannot delete the last admin account.'}), 400

    try:
        User.query.filter_by(id=user_id).delete()
        db.session.commit()
        _invalidate_admin_exists_cache()
        logger.info(f'Successfully deleted user with id {user_id}.')
        return jsonify({'success': True})
    except Exception as e:
        db.session.rollback()
        logger.error(f'Could not delete user with id {user_id}: {e}')
        return jsonify({'success': False, 'error': 'Delete failed.'}), 500

@auth_blueprint.route('/api/user', methods=['PATCH'])
@login_required
@access_required('admin')
def update_user():
    success = True
    errors = []
    data = request.json or {}
    user_id = data.get('user_id')
    username = (data.get('user') or '').strip()
    password = data.get('password')
    admin_access = data.get('admin_access')
    shop_access = data.get('shop_access')
    backup_access = data.get('backup_access')
    cheat_access = data.get('cheat_access')
    max_rating = normalize_max_rating(data.get('max_rating'))

    if not user_id:
        errors.append('Missing user id.')
    if not username:
        errors.append('Username is required.')
    if admin_access is None or shop_access is None or backup_access is None or cheat_access is None:
        errors.append('Missing access configuration.')

    user = User.query.filter_by(id=user_id).first() if not errors else None
    if not user:
        errors.append('User not found.')

    if password:
        errors.extend(password_policy_errors(password))

    if user and username != user.user:
        if username_conflicts(username, exclude_user_id=user.id):
            errors.append('Username already exists.')

    if user and user.admin_access and admin_access is False:
        admin_count = User.query.filter_by(admin_access=True).count()
        if admin_count <= 1:
            errors.append('Cannot remove the last admin account.')

    if errors:
        success = False
    else:
        if admin_access:
            shop_access = True
            backup_access = True
            cheat_access = True
        user.user = username
        user.admin_access = admin_access
        user.shop_access = shop_access
        user.backup_access = backup_access
        user.cheat_access = cheat_access
        user.max_rating = max_rating
        if getattr(user, 'frozen', False) and admin_access:
            user.frozen = False
            user.frozen_message = None
        if password:
            user.password = generate_password_hash(password, method='scrypt')
            bump_session_version(user)
        db.session.commit()
        refresh_own_session(user)
        _invalidate_admin_exists_cache()
        logger.info(f'Successfully updated user {user.id} ({username}).')

    resp = {
        'success': success,
        'errors': errors
    }
    return jsonify(resp)

@auth_blueprint.route('/api/user/password', methods=['PATCH'])
@login_required
def reset_user_password():
    success = True
    errors = []
    data = request.json or {}
    requested_user_id = data.get('user_id')
    password = data.get('password')
    current_password = data.get('current_password')

    requester_id = getattr(current_user, 'id', None)
    requester_is_admin = bool(getattr(current_user, 'is_admin', False))
    target_user_id = requested_user_id if requested_user_id not in (None, '') else requester_id

    if not target_user_id:
        errors.append('Missing user id.')
    if not password:
        errors.append('Password is required.')

    user = User.query.filter_by(id=target_user_id).first() if not errors else None
    if not user:
        errors.append('User not found.')
    if not requester_is_admin:
        if user and int(getattr(user, 'id', 0) or 0) != int(requester_id or 0):
            errors.append('You can only change your own password.')
        if not current_password:
            errors.append('Current password is required.')
        elif user and not check_password_hash(user.password, current_password):
            errors.append('Current password is incorrect.')
    if password:
        errors.extend(password_policy_errors(password))

    if errors:
        success = False
    else:
        user.password = generate_password_hash(password, method='scrypt')
        bump_session_version(user)
        db.session.commit()
        refresh_own_session(user)
        if requester_is_admin and int(getattr(user, 'id', 0) or 0) != int(requester_id or 0):
            logger.info(f'Successfully reset password for user {user.id} ({user.user}).')
        else:
            logger.info(f'User {user.id} ({user.user}) changed their password.')

    resp = {
        'success': success,
        'errors': errors
    }
    return jsonify(resp)

@auth_blueprint.route('/api/user/signup', methods=['POST'])
@access_required('admin')
def signup_post():
    signup_success = True
    data = request.json

    username = data['user']
    password = data['password']
    admin_access = data['admin_access']
    max_rating = normalize_max_rating(data.get('max_rating'))
    policy_errors = password_policy_errors(password)
    if policy_errors:
        return jsonify({'success': False, 'status_code': 400, 'errors': policy_errors}), 400
    if not admin_account_created() and not setup_token_valid(data.get('setup_token')):
        logger.warning('Rejected first-admin signup without a valid setup token.')
        return jsonify({'success': False, 'status_code': 403, 'errors': [
            'Enter the setup token from the server log or config/setup-token.txt.']}), 403
    if admin_access:
        shop_access = True
        backup_access = True
        cheat_access = True
    else:
        shop_access = data['shop_access']
        backup_access = data['backup_access']
        cheat_access = data.get('cheat_access', True)

    user = User.query.filter_by(user=username).first() # if this returns a user, then the user already exists in database

    if user is None and username_conflicts(username):
        logger.error(f'Error creating user {username}, the name or its save folder is already in use')
        return jsonify({'success': False, 'status_code': 400, 'errors': ['Username already exists.']}), 400

    if user: # if a user is found, we want to redirect back to signup page so user can try again
        logger.error(f'Error creating user {username}, user already exists')
        # Todo redirect to incoming page or return success: false
        return redirect(url_for('auth.signup'))
    
    existing_admin = admin_account_created()
    if not existing_admin and not admin_access:
        logger.error(f'Error creating user {username}, first account created must be admin')
        resp = {
            'success': False,
            'status_code': 400,
            'location': '/settings',
        } 
        return jsonify(resp)

    # create a new user with the form data. Hash the password so the plaintext version isn't saved.
    create_or_update_user(username, password, admin_access, shop_access, backup_access, cheat_access, max_rating=max_rating)
    
    logger.info(f'Successfully created user {username}.')

    resp = {
        'success': signup_success
    } 

    if not existing_admin and admin_access:
        logger.debug('First admin account created')
        clear_setup_token()
        try:
            set_security_settings({'setup_complete': True})
        except Exception:
            pass
        resp['status_code'] = 302,
        resp['location'] = '/settings'
    
    return jsonify(resp)


def _resolve_app_password_target_user(raw_user_id):
    """Return (user, error_response). Non-admins may only act on their own account."""
    requester_id = int(getattr(current_user, 'id', 0) or 0)
    if raw_user_id in (None, ''):
        target_id = requester_id
    else:
        try:
            target_id = int(raw_user_id)
        except (TypeError, ValueError):
            return None, (jsonify({'success': False, 'errors': ['Invalid user id.']}), 400)
    if target_id != requester_id and not bool(getattr(current_user, 'is_admin', False)):
        return None, (jsonify({'success': False, 'errors': ['Forbidden.']}), 403)
    user = User.query.filter_by(id=target_id).first()
    if user is None:
        return None, (jsonify({'success': False, 'errors': ['User not found.']}), 404)
    return user, None


@auth_blueprint.route('/api/user/app-passwords', methods=['GET'])
@login_required
def list_app_passwords():
    user, error_response = _resolve_app_password_target_user(request.args.get('user_id'))
    if error_response:
        return error_response
    rows = app_passwords.list_for_user(user.id)
    max_days = app_passwords.policy_max_days()
    return jsonify({
        'success': True,
        'user_id': user.id,
        'allowed_scopes': app_passwords.allowed_scopes_for_user(user),
        'max_days': max_days,
        'app_passwords': [app_passwords.serialize(row, max_days=max_days) for row in rows],
    })


@auth_blueprint.route('/api/user/app-passwords', methods=['POST'])
@login_required
def create_app_password_api():
    data = request.get_json(silent=True) or {}
    # App passwords are always created for the signed-in account.
    user = User.query.filter_by(id=getattr(current_user, 'id', None)).first()
    label, scopes, expires_at, errors = app_passwords.validate_create_request(
        user,
        data.get('label'),
        data.get('scopes'),
        data.get('expires_in_days'),
    )
    if errors:
        return jsonify({'success': False, 'errors': errors}), 400
    try:
        row, secret = app_passwords.create_app_password(user, label, scopes, expires_at=expires_at)
    except Exception as e:
        db.session.rollback()
        logger.error(f'Failed to create app password for user {getattr(user, "id", None)}: {e}')
        return jsonify({'success': False, 'errors': ['Could not create app password.']}), 500
    _log_login_event('app_password_created', username=user.user, ok=True, status_code=200, window_s=0)
    payload = app_passwords.serialize(row)
    payload['secret'] = secret
    return jsonify({'success': True, 'app_password': payload})


@auth_blueprint.route('/api/user/app-passwords/<int:credential_id>', methods=['DELETE'])
@login_required
def revoke_app_password_api(credential_id):
    row = AppPasswords.query.filter_by(id=credential_id).first()
    is_admin = bool(getattr(current_user, 'is_admin', False))
    if row is None or (row.user_id != int(getattr(current_user, 'id', 0) or 0) and not is_admin):
        return jsonify({'success': False, 'errors': ['App password not found.']}), 404
    app_passwords.revoke_app_password(row)
    owner_name = row.user.user if row.user is not None else None
    _log_login_event('app_password_revoked', username=owner_name, ok=True, status_code=200, window_s=0)
    return jsonify({'success': True, 'app_password': app_passwords.serialize(row)})


@auth_blueprint.route('/logout')
@login_required
def logout():
    try:
        username = None
        try:
            if current_user.is_authenticated:
                username = current_user.user
        except Exception:
            username = None
        _log_login_event('logout', username=username, ok=True, status_code=200, window_s=0)
    except Exception:
        pass
    from flask import session
    from app import oidc
    via_sso = bool(session.pop(oidc.SESSION_SOURCE_KEY, False))
    logout_user()
    if via_sso:
        try:
            provider_logout = oidc.end_session_redirect(oidc.external_base_url() + url_for('auth.login'))
            if provider_logout is not None:
                return provider_logout
        except Exception as e:
            logger.warning(f'SSO logout redirect failed: {e}')
    return redirect('/')
