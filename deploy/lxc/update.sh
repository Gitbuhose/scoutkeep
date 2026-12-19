#!/bin/sh
# Updates ScoutKeep: pulls the newest version, refreshes the dependencies and restarts the services.
#
#   /opt/scoutkeep/deploy/lxc/update.sh
set -eu

APP=/opt/scoutkeep
[ "$(id -u)" -eq 0 ] || { echo "Please run as root" >&2; exit 1; }

git -C "$APP" pull --ff-only
exec "$APP/deploy/lxc/install.sh"
