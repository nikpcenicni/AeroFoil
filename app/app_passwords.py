"""Per-device app passwords for shop clients such as CyberFoil and Tinfoil.

Shop clients can only send HTTP Basic credentials, so each device gets its own
generated login name and a high-entropy secret. Only a SHA-256 hash of the
secret is stored; the plaintext is returned once at creation time.
"""

import datetime
import hashlib
import hmac
import logging
import re
import secrets

from flask import g, has_request_context

from app.db import db, AppPasswords, User, utc_now

logger = logging.getLogger('main')

VALID_SCOPES = ('shop', 'backup')
SECRET_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'
SECRET_LENGTH = 20
SECRET_GROUP = 4
LOGIN_SUFFIX_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'
LOGIN_SUFFIX_LENGTH = 4
LABEL_MAX_LENGTH = 64
LOGIN_NAME_MAX_LENGTH = 100
MAX_EXPIRY_DAYS = 3650
LAST_USED_WRITE_INTERVAL_S = 60
REVOKED_RETENTION_DAYS = 30

# Compared against when the login name is unknown so lookups take similar time.
_DUMMY_HASH = hashlib.sha256(b'aerofoil-app-password-dummy').hexdigest()


def _slugify(value, max_length):
    text = re.sub(r'[^a-z0-9]+', '-', str(value or '').strip().lower()).strip('-')
    return text[:max_length].strip('-')


def normalize_secret(secret):
    """Uppercase and drop separators so users may type the secret with or without dashes."""
    return re.sub(r'[\s\-]+', '', str(secret or '')).upper()


def hash_secret(secret):
    return hashlib.sha256(normalize_secret(secret).encode('utf-8')).hexdigest()


def generate_secret():
    raw = ''.join(secrets.choice(SECRET_ALPHABET) for _ in range(SECRET_LENGTH))
    return '-'.join(raw[i:i + SECRET_GROUP] for i in range(0, SECRET_LENGTH, SECRET_GROUP))


def _login_name_taken(login_name):
    if User.query.filter_by(user=login_name).first() is not None:
        return True
    return AppPasswords.query.filter_by(login_name=login_name).first() is not None


def generate_login_name(username, label):
    user_part = _slugify(username, 40) or 'user'
    label_part = _slugify(label, 24) or 'device'
    base = f'{user_part}-{label_part}'[:LOGIN_NAME_MAX_LENGTH - LOGIN_SUFFIX_LENGTH - 1]
    for _ in range(20):
        suffix = ''.join(secrets.choice(LOGIN_SUFFIX_ALPHABET) for _ in range(LOGIN_SUFFIX_LENGTH))
        candidate = f'{base}-{suffix}'
        if not _login_name_taken(candidate):
            return candidate
    raise RuntimeError('Could not generate a unique app password login name.')


def is_app_password_login_name(name):
    if not name:
        return False
    return AppPasswords.query.filter_by(login_name=str(name)).first() is not None


def allowed_scopes_for_user(user):
    scopes = []
    if user is None:
        return scopes
    if bool(getattr(user, 'shop_access', False)):
        scopes.append('shop')
        if bool(getattr(user, 'backup_access', False)):
            scopes.append('backup')
    return scopes


def normalize_scopes(raw_scopes):
    if isinstance(raw_scopes, str):
        raw_scopes = raw_scopes.split(',')
    if not isinstance(raw_scopes, (list, tuple, set)):
        return []
    out = []
    for scope in raw_scopes:
        key = str(scope or '').strip().lower()
        if key in VALID_SCOPES and key not in out:
            out.append(key)
    return out


def policy_max_days():
    """Admin-configured maximum lifetime in days (0 = no limit)."""
    try:
        from app.settings import load_settings
        value = int(((load_settings() or {}).get('security') or {}).get('app_password_max_days') or 0)
    except Exception:
        return 0
    return max(0, value)


def effective_expires_at(credential, max_days=None):
    """The earlier of the credential's own expiry and the lifetime policy."""
    max_days = policy_max_days() if max_days is None else max_days
    candidates = []
    if getattr(credential, 'expires_at', None) is not None:
        candidates.append(credential.expires_at)
    created_at = getattr(credential, 'created_at', None)
    if max_days and created_at is not None:
        candidates.append(created_at + datetime.timedelta(days=max_days))
    return min(candidates) if candidates else None


def is_expired(credential, now=None, max_days=None):
    expires_at = effective_expires_at(credential, max_days=max_days)
    if expires_at is None:
        return False
    return expires_at <= (now or utc_now())


def is_active(credential, now=None):
    if credential is None or getattr(credential, 'revoked_at', None) is not None:
        return False
    return not is_expired(credential, now=now)


def _to_ts(value):
    if value is None:
        return None
    try:
        return int(value.replace(tzinfo=datetime.timezone.utc).timestamp())
    except Exception:
        return None


def serialize(credential, now=None, max_days=None):
    max_days = policy_max_days() if max_days is None else max_days
    if credential.revoked_at is None and not is_expired(credential, now=now, max_days=max_days):
        status = 'active'
    elif getattr(credential, 'revoked_at', None) is not None:
        status = 'revoked'
    else:
        status = 'expired'
    return {
        'id': credential.id,
        'user_id': credential.user_id,
        'label': credential.label,
        'login_name': credential.login_name,
        'scopes': credential.scope_list(),
        'status': status,
        'created_at': _to_ts(credential.created_at),
        'last_used_at': _to_ts(credential.last_used_at),
        'last_used_ip': credential.last_used_ip or '',
        'expires_at': _to_ts(effective_expires_at(credential, max_days=max_days)),
        'revoked_at': _to_ts(credential.revoked_at),
    }


def validate_create_request(user, label, scopes, expires_in_days):
    """Return (clean_label, clean_scopes, expires_at, errors)."""
    errors = []
    clean_label = str(label or '').strip()
    if not clean_label:
        errors.append('Label is required.')
    elif len(clean_label) > LABEL_MAX_LENGTH:
        errors.append(f'Label must be at most {LABEL_MAX_LENGTH} characters.')

    if user is None or bool(getattr(user, 'frozen', False)) or not bool(getattr(user, 'shop_access', False)):
        errors.append('Shop access is required to create app passwords.')

    clean_scopes = normalize_scopes(scopes)
    if not clean_scopes:
        errors.append('Select at least one scope.')
    allowed = allowed_scopes_for_user(user)
    for scope in clean_scopes:
        if scope not in allowed:
            errors.append(f'You do not have access to the "{scope}" scope.')

    expires_at = None
    max_days = policy_max_days()
    limit = max_days or MAX_EXPIRY_DAYS
    if expires_in_days not in (None, '', 0, '0'):
        try:
            days = int(expires_in_days)
        except (TypeError, ValueError):
            days = -1
        if days < 1 or days > limit:
            errors.append(f'Expiry must be between 1 and {limit} days.')
        else:
            expires_at = utc_now() + datetime.timedelta(days=days)
    elif max_days:
        errors.append(f'App passwords must expire within {max_days} days.')

    return clean_label, clean_scopes, expires_at, errors


def create_app_password(user, label, scopes, expires_at=None):
    """Create a credential and return (row, plaintext_secret)."""
    secret = generate_secret()
    row = AppPasswords(
        user_id=user.id,
        label=label,
        login_name=generate_login_name(getattr(user, 'user', ''), label),
        secret_hash=hash_secret(secret),
        scopes=','.join(scopes),
        created_at=utc_now(),
        expires_at=expires_at,
    )
    db.session.add(row)
    db.session.commit()
    logger.info('Created app password %s for user %s.', row.login_name, getattr(user, 'user', user.id))
    return row, secret


def revoke_app_password(credential):
    if credential.revoked_at is None:
        credential.revoked_at = utc_now()
        db.session.commit()
        logger.info('Revoked app password %s.', credential.login_name)
    return credential


def purge_revoked(now=None):
    cutoff = (now or utc_now()) - datetime.timedelta(days=REVOKED_RETENTION_DAYS)
    try:
        removed = AppPasswords.query.filter(
            AppPasswords.revoked_at.isnot(None),
            AppPasswords.revoked_at < cutoff,
        ).delete(synchronize_session=False)
        if removed:
            db.session.commit()
        return int(removed or 0)
    except Exception as exc:
        db.session.rollback()
        logger.warning('Failed to purge revoked app passwords: %s', exc)
        return 0


def list_for_user(user_id):
    purge_revoked()
    return (
        AppPasswords.query.filter_by(user_id=user_id)
        .order_by(AppPasswords.created_at.desc(), AppPasswords.id.desc())
        .all()
    )


def count_active_by_user():
    now = utc_now()
    max_days = policy_max_days()
    counts = {}
    for row in AppPasswords.query.filter(AppPasswords.revoked_at.is_(None)).all():
        if is_expired(row, now=now, max_days=max_days):
            continue
        counts[row.user_id] = counts.get(row.user_id, 0) + 1
    return counts


def find_by_login_name(login_name):
    if not login_name:
        return None
    return AppPasswords.query.filter_by(login_name=str(login_name)).first()


def verify_secret(credential, secret):
    expected = credential.secret_hash if credential is not None else _DUMMY_HASH
    matches = hmac.compare_digest(str(expected or ''), hash_secret(secret))
    return bool(matches and credential is not None)


def record_use(credential, remote_addr=None, now=None):
    now = now or utc_now()
    remote = str(remote_addr or '').strip()[:64] or None
    last = credential.last_used_at
    stale = last is None or (now - last).total_seconds() >= LAST_USED_WRITE_INTERVAL_S
    if not stale and remote == credential.last_used_ip:
        return False
    try:
        credential.last_used_at = now
        credential.last_used_ip = remote
        db.session.commit()
        return True
    except Exception as exc:
        db.session.rollback()
        logger.warning('Failed to record app password use: %s', exc)
        return False


def owner_username_for_login(login_name):
    """Map a Basic-auth username to the account it acts for.

    Login names never collide with usernames, so a real username maps to itself
    and an app-password login name maps to its owner. Cached per request.
    """
    name = str(login_name or '').strip()
    if not name:
        return None
    cache = None
    if has_request_context():
        cache = g.setdefault('_app_password_owner_cache', {})
        if name in cache:
            return cache[name]
    resolved = name
    try:
        if User.query.filter_by(user=name).first() is None:
            credential = find_by_login_name(name)
            if credential is not None and credential.user is not None:
                resolved = credential.user.user
    except Exception:
        resolved = name
    if cache is not None:
        cache[name] = resolved
    return resolved
