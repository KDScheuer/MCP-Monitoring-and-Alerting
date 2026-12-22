#!/bin/bash
# Installs or updates the deploy script on an LXC that runs a stack from this repo (grafana, sre-bot).
# Run it there as root, by hand: deploy/install.sh [compose file], default compose/<hostname>/docker-compose.yml.
# It's manual on purpose: a merged change can't replace the program that checks merged changes.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
LIVE=/opt/sre-bot
STATE=/var/lib/sre-deploy/state.json
STACK=${1:-compose/$(hostname)/docker-compose.yml}

# The first time, turn the folder into a checkout of main, but only if any files in it already match.
# On a new LXC the folder is empty, so the stack is started here once; after that, merges deploy it.
if [ ! -f "$STATE" ]; then
  FIRST=yes
  install -d -m 755 "$LIVE"
  [ -d "$LIVE/.git" ] || git -C "$LIVE" init --quiet --initial-branch main
  git -C "$LIVE" remote get-url origin >/dev/null 2>&1 ||
    git -C "$LIVE" remote add origin https://github.com/KDScheuer/MCP-Monitoring-and-Alerting.git
  git -C "$LIVE" fetch --quiet origin main
  git -C "$LIVE" reset --quiet origin/main
  DIFFERENT=$(git -C "$LIVE" diff --name-only --diff-filter=M)
  if [ -n "$DIFFERENT" ]; then
    echo "These files differ from GitHub, so nothing was installed:"; echo "$DIFFERENT"; exit 1
  fi
  git -C "$LIVE" checkout --quiet --force --detach origin/main
fi
[ -f "$LIVE/$STACK" ] || { echo "$STACK isn't on main, so nothing was installed"; exit 1; }
if [ "${FIRST:-}" = yes ]; then
  (umask 022; docker compose -f "$LIVE/$STACK" up --detach --wait)
  install -d -m 700 "$(dirname "$STATE")"
  echo "{\"good\": \"$(git -C "$LIVE" rev-parse HEAD)\"}" > "$STATE"
fi

[ -f /etc/sre/deploy.env ] || echo "Note: /etc/sre/deploy.env is missing, so no notifications will be sent"
install -m 755 "$HERE/sre_deploy.py" /usr/local/bin/sre-deploy
install -m 644 "$HERE/sre-deploy.service" "$HERE/sre-deploy.timer" /etc/systemd/system/
install -d -m 755 /etc/systemd/system/sre-deploy.service.d
printf '[Service]\nEnvironment=DEPLOY_STACK=%s\n' "$STACK" > /etc/systemd/system/sre-deploy.service.d/stack.conf
systemctl daemon-reload
systemctl enable --now sre-deploy.timer
echo "Installed for $STACK. Logs: journalctl -u sre-deploy"
