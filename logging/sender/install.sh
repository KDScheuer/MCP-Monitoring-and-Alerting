#!/bin/bash
# Sends this machine's system log, including its Docker containers' output, to the grafana LXC.
# Run it as root on an LXC or a Proxmox node.
#
# On a machine with Docker it also switches Docker's logs into the system log, which needs every
# container to be recreated. That's a restart of a few seconds, so it only happens with --docker.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
RECEIVER=${RECEIVER:-http://192.168.0.158:19532}
STATE=/var/lib/private/systemd/journal-upload/state

if command -v docker >/dev/null && [ "${1:-}" != "--docker" ]; then
  echo "This machine has Docker. Run again with --docker to switch its logs over (containers restart)."; exit 1
fi

apt-get update -q >/dev/null
apt-get install -y -q --no-install-recommends systemd-journal-remote >/dev/null
# The package can also receive logs. This machine only sends.
systemctl disable --now systemd-journal-remote.socket systemd-journal-remote.service >/dev/null 2>&1 || true

install -d -m 755 /etc/systemd/journal-upload.conf.d
printf '[Upload]\nURL=%s\n' "$RECEIVER" > /etc/systemd/journal-upload.conf.d/sre.conf

# Start from now, so the first run doesn't send the whole history
if [ ! -f "$STATE" ]; then
  install -d -m 700 /var/lib/private "$(dirname "$STATE")"
  echo "LAST_CURSOR=$(journalctl -n 1 -o export | sed -n 's/^__CURSOR=//p')" > "$STATE"
fi

if [ "${1:-}" = "--docker" ]; then
  if ! grep -qs '"log-driver": *"journald"' /etc/docker/daemon.json; then
    [ -s /etc/docker/daemon.json ] && { echo "/etc/docker/daemon.json already has settings. Add \"log-driver\": \"journald\" by hand."; exit 1; }
    printf '{\n  "log-driver": "journald"\n}\n' > /etc/docker/daemon.json
    systemctl restart docker
  fi
  # A container keeps the log setting it was created with, so recreate each Compose project
  docker ps -a --format '{{.Label "com.docker.compose.project.config_files"}}|{{.Label "com.docker.compose.project.working_dir"}}' | sort -u |
    while IFS='|' read -r files dir; do
      [ -n "$files" ] || continue
      args=(); IFS=',' read -ra list <<< "$files"; for f in "${list[@]}"; do args+=(-f "$f"); done
      echo "Recreating $dir"; (cd "$dir" && docker compose "${args[@]}" up -d --force-recreate --quiet-pull)
    done
  others=$(docker ps -a --filter "label=com.docker.compose.project" --format x | wc -l)
  [ "$(docker ps -a --format x | wc -l)" = "$others" ] || echo "Some containers aren't from Compose. Recreate them by hand to move their logs."
fi

systemctl enable --now systemd-journal-upload.service
sleep 3
systemctl is-active --quiet systemd-journal-upload.service && echo "Sending logs to $RECEIVER" || { journalctl -u systemd-journal-upload -n 10 --no-pager; exit 1; }
