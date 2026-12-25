#!/bin/sh
# Installs ScoutKeep in an LXC container or VM (Debian 12+/Ubuntu 24.04+). Safe to run again.
#
#   apt install -y git python3 python3-venv
#   git clone https://github.com/Gitbuhose/scoutkeep.git /opt/scoutkeep
#   /opt/scoutkeep/deploy/lxc/install.sh
#
# The MySQL driver is installed when SCOUTKEEP_DATABASE_URL in config.env starts with mysql.
# The units use systemd sandboxing; in an unprivileged Proxmox LXC this needs the feature nesting=1.
set -eu
umask 022

APP=/opt/scoutkeep
DATA=/var/lib/scoutkeep
CONF=/etc/scoutkeep
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" -eq 0 ] || { echo "Please run as root" >&2; exit 1; }
[ "$HERE" = "$APP/deploy/lxc" ] || { echo "The repository must be at $APP (found: $HERE)" >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' \
  || { echo "Python 3.11 or newer is needed" >&2; exit 1; }
python3 -c 'import ensurepip' 2>/dev/null || { echo "python3-venv is missing: apt install python3-venv" >&2; exit 1; }

# 1. System user without login; the services never run as root
if ! id scoutkeep >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin scoutkeep
  echo "Created system user scoutkeep"
fi

# 2. Data and settings (an existing config.env is never overwritten)
install -d -m 750 -o scoutkeep -g scoutkeep "$DATA"
install -d -m 750 -o root -g scoutkeep "$CONF"
[ -f "$CONF/config.env" ] || install -m 640 -o root -g scoutkeep "$APP/deploy/config/config.env.example" "$CONF/config.env"

# 3. Python environment (rebuilt if it is broken, e.g. after a distribution upgrade)
"$APP/.venv/bin/python" -c '' 2>/dev/null || python3 -m venv --clear "$APP/.venv"
"$APP/.venv/bin/pip" install --quiet --upgrade pip
TARGET="$APP"
grep -Eq '^SCOUTKEEP_DATABASE_URL=["'\'']?mysql' "$CONF/config.env" && TARGET="$APP[mysql]"
# the versions of uv.lock, the ones the tests ran with
CONSTRAINTS=$(mktemp)
trap 'rm -f "$CONSTRAINTS"' EXIT
python3 "$APP/deploy/constraints.py" > "$CONSTRAINTS"
"$APP/.venv/bin/pip" install --quiet --upgrade --upgrade-strategy eager --constraint "$CONSTRAINTS" "$TARGET"

# 4. Database schema, as the service user (the app reads config.env itself)
runuser -u scoutkeep -- "$APP/.venv/bin/scoutkeep-migrate"

# 5. systemd units
install -m 644 "$APP/deploy/lxc/scoutkeep-web.service" /etc/systemd/system/
install -m 644 "$APP/deploy/lxc/scoutkeep-worker.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --quiet scoutkeep-web scoutkeep-worker
systemctl restart scoutkeep-web scoutkeep-worker
sleep 2
for u in scoutkeep-web scoutkeep-worker; do
  systemctl is-active --quiet "$u" || {
    echo "$u did not start: journalctl -u $u (226/NAMESPACE in an LXC: enable nesting=1)" >&2; exit 1; }
done

PORT=$(sed -n 's/^SCOUTKEEP_WEB_PORT=//p' "$CONF/config.env" | tr -d "\"' ")
echo "ScoutKeep runs on port ${PORT:-8080}. Settings: $CONF/config.env"
