#!/bin/bash
# Installs the log receiver on the grafana LXC. Run it there as root, by hand.
# Every LXC and node sends its system log here (see logging/sender). The receiver only accepts logs:
# nothing can be read back from it. Alloy reads the files it writes and passes them to Loki.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C

apt-get update -q >/dev/null
apt-get install -y -q systemd-journal-remote >/dev/null

# Plain HTTP on the LAN, one file per sending host
install -d -m 755 /etc/systemd/system/systemd-journal-remote.service.d
cat > /etc/systemd/system/systemd-journal-remote.service.d/sre.conf <<'CONF'
[Service]
ExecStart=
ExecStart=/usr/lib/systemd/systemd-journal-remote --listen-http=-3 --output=/var/log/journal/remote/
CONF

# Disk limits for the received files. Loki keeps its own copy for 7 days, so these are only a buffer.
install -d -m 755 /etc/systemd/journal-remote.conf.d
cat > /etc/systemd/journal-remote.conf.d/sre.conf <<'CONF'
[Remote]
SplitMode=host
MaxUse=3G
KeepFree=4G
CONF

install -d -m 755 -o systemd-journal-remote -g systemd-journal-remote /var/log/journal/remote
systemctl daemon-reload
systemctl enable --now systemd-journal-remote.socket
systemctl restart systemd-journal-remote.service 2>/dev/null || true
echo "Listening on port 19532. Received logs: /var/log/journal/remote"
