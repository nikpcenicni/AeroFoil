"""Browser-facing hardening: security headers, Secure cookies and a same-origin check.

Call init_app() before LoginManager.init_app() so the cookie hook runs after
Flask-Login has set its remember-me cookie.
"""

import logging
import os
from urllib.parse import urlparse

from flask import jsonify, request
from flask.sessions import SecureCookieSessionInterface

from app.settings import load_settings

logger = logging.getLogger('main')

UNSAFE_METHODS = ('POST', 'PUT', 'PATCH', 'DELETE')
_warned_origins = set()


def _env_bool(name, default=False):
    raw = os.environ.get(name)
    if raw is None:
        return default
    return str(raw).strip().lower() in ('1', 'true', 'yes', 'on')


def _env_int(name, default=0):
    try:
        return max(0, int(str(os.environ.get(name, default)).strip()))
    except (TypeError, ValueError):
        return default


def _env_csv(name):
    return [part.strip() for part in str(os.environ.get(name) or '').split(',') if part.strip()]


def _settings():
    try:
        return load_settings() or {}
    except Exception:
        return {}


def request_is_https(settings=None):
    """True when the browser reached AeroFoil over HTTPS, directly or via a trusted proxy."""
    if request.is_secure:
        return True
    from app.auth import _peer_is_trusted_proxy, _trust_proxy_headers
    settings = settings if settings is not None else _settings()
    if _trust_proxy_headers(settings) and _peer_is_trusted_proxy(settings):
        proto = (request.headers.get('X-Forwarded-Proto') or '').split(',')[0].strip().lower()
        return proto == 'https'
    return False


def _netloc(value):
    text = str(value or '').strip()
    if not text:
        return ''
    if '://' not in text:
        text = 'http://' + text
    try:
        return (urlparse(text).netloc or '').lower()
    except ValueError:
        return ''


def allowed_origins(settings=None):
    """Hosts that state-changing browser requests may come from."""
    settings = settings if settings is not None else _settings()
    hosts = {_netloc(request.host)}
    forwarded_host = (request.headers.get('X-Forwarded-Host') or '').split(',')[0].strip()
    if forwarded_host:
        hosts.add(_netloc(forwarded_host))
    shop_host = ((settings.get('shop') or {}).get('host') or '')
    if shop_host:
        hosts.add(_netloc(shop_host))
    configured = list(((settings.get('security') or {}).get('csrf_trusted_origins') or []))
    configured += _env_csv('AEROFOIL_CSRF_TRUSTED_ORIGINS')
    hosts.update(_netloc(item) for item in configured)
    hosts.discard('')
    return hosts


def _request_origin():
    origin = request.headers.get('Origin')
    if origin is not None:
        return origin.strip()
    referer = request.headers.get('Referer')
    if referer:
        parsed = urlparse(referer)
        if parsed.scheme and parsed.netloc:
            return f'{parsed.scheme}://{parsed.netloc}'
    return None


def _has_ambient_credentials(app):
    cookie_names = (app.config.get('SESSION_COOKIE_NAME', 'session'),
                    app.config.get('REMEMBER_COOKIE_NAME', 'remember_token'))
    return any(name in request.cookies for name in cookie_names)


def csrf_check_enabled(settings=None):
    if not _env_bool('AEROFOIL_CSRF_ORIGIN_CHECK', True):
        return False
    settings = settings if settings is not None else _settings()
    return bool((settings.get('security') or {}).get('csrf_origin_check', True))


def check_same_origin(app):
    """Return a 403 response for cross-site state-changing requests, else None."""
    if request.method not in UNSAFE_METHODS:
        return None
    # Shop clients authenticate with Basic auth on every request; browsers cannot
    # attach an Authorization header cross-site without a CORS preflight.
    if request.authorization is not None:
        return None
    # Without a session cookie there is nothing for a forged request to ride on.
    if not _has_ambient_credentials(app):
        return None
    settings = _settings()
    if not csrf_check_enabled(settings):
        return None
    origin = _request_origin()
    if origin is None:
        # Non-browser clients send neither header.
        return None
    origin_host = _netloc(origin) if origin != 'null' else ''
    if origin_host and origin_host in allowed_origins(settings):
        return None
    if origin_host not in _warned_origins:
        _warned_origins.add(origin_host)
        logger.warning(
            'Blocked a cross-site %s to %s from origin %r. If this is your own AeroFoil URL behind a proxy, '
            'forward the Host header or add it to AEROFOIL_CSRF_TRUSTED_ORIGINS.',
            request.method, request.path, origin,
        )
    return jsonify({'success': False, 'error': 'Cross-site request blocked.'}), 403


def _add_secure_flag(response):
    cookies = response.headers.getlist('Set-Cookie')
    if not cookies:
        return
    updated = []
    for cookie in cookies:
        attributes = [part.strip().lower() for part in cookie.split(';')[1:]]
        updated.append(cookie if 'secure' in attributes else cookie + '; Secure')
    response.headers.remove('Set-Cookie')
    for cookie in updated:
        response.headers.add('Set-Cookie', cookie)


def apply_security_headers(response):
    headers = response.headers
    headers.setdefault('X-Content-Type-Options', 'nosniff')
    headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    headers.setdefault('Referrer-Policy', 'same-origin')
    if 'Content-Security-Policy' not in headers:
        headers['Content-Security-Policy'] = "frame-ancestors 'self'"
    settings = _settings()
    https = request_is_https(settings)
    max_age = _env_int('AEROFOIL_HSTS_MAX_AGE', 0)
    if https and max_age:
        headers.setdefault('Strict-Transport-Security', f'max-age={max_age}')
    if https or _env_bool('AEROFOIL_SECURE_COOKIES', False):
        _add_secure_flag(response)
    return response


class HttpsAwareSessionInterface(SecureCookieSessionInterface):
    """Mark the session cookie Secure whenever the request arrived over HTTPS.

    Flask writes the session cookie after after_request hooks run, so the
    header rewrite in apply_security_headers cannot cover it.
    """

    def get_cookie_secure(self, app):
        if super().get_cookie_secure(app):
            return True
        try:
            return request_is_https()
        except Exception:
            return False


def init_app(app):
    if _env_bool('AEROFOIL_SECURE_COOKIES', False):
        app.config['SESSION_COOKIE_SECURE'] = True
        app.config['REMEMBER_COOKIE_SECURE'] = True
    app.session_interface = HttpsAwareSessionInterface()

    @app.before_request
    def _same_origin_guard():
        return check_same_origin(app)

    @app.after_request
    def _security_headers(response):
        try:
            return apply_security_headers(response)
        except Exception:
            logger.exception('Failed to apply security headers')
            return response
