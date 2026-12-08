#!/bin/bash
set -e

# Retrieve from Environment variables, or use 1000 as default
gid=${PGID:-1000}
uid=${PUID:-1000}

# Running as root gives a compromised app full control of the container and any
# mounted volumes, so require an explicit opt-in.
if [ "${uid}" = "0" ] || [ "${gid}" = "0" ]; then
  if [ "${AEROFOIL_ALLOW_ROOT:-false}" != "true" ]; then
    echo "Refusing to run AeroFoil as root (PUID/PGID=0). Use a non-root PUID/PGID, or set AEROFOIL_ALLOW_ROOT=true." >&2
    exit 1
  fi
fi

# Ensure group exists for requested GID.
if ! getent group "${gid}" >/dev/null 2>&1; then
  groupadd -g "${gid}" aerofoil
fi
GROUP=$(getent group "${gid}" | cut -d ":" -f 1)

# Ensure user exists for requested UID and belongs to that group.
if ! getent passwd "${uid}" >/dev/null 2>&1; then
  useradd -u "${uid}" -g "${GROUP}" -M -s /usr/sbin/nologin aerofoil
fi

# Only data directories are writable by the app; the application code stays
# owned by root so the app cannot modify itself.
mkdir -p /app/data /app/config
chown -R "${uid}:${gid}" /app/data /app/config
if [ -d /app/conversion-tmp ]; then
  chown -R "${uid}:${gid}" /app/conversion-tmp
fi
# HOME for the app process (tools such as nsz keep state here).
chown -R "${uid}:${gid}" /root

echo "Starting AeroFoil"

exec setpriv --reuid="${uid}" --regid="${gid}" --init-groups python /app/app.py
