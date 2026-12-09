#!/bin/sh
# Turns a UniFi Cloud Key Gen1 (UC-CK, stock firmware) into a WatchDog box.
# Run as root ON THE CLOUD KEY, from the folder holding `watchdog` and `watchdog.service`.
# See INSTALL.md. A factory reset (hold the reset button ~10 s) undoes all of this.
set -e
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 1; }
[ -f watchdog ] && [ -f watchdog.service ] || { echo "watchdog and watchdog.service must be next to this script" >&2; exit 1; }
grep -q "^UCK\." /usr/lib/version 2>/dev/null || echo "Warning: this doesn't look like a Cloud Key Gen1. Carrying on anyway."

echo "== Removing the UniFi controller and its web UI (frees ~1 GB RAM, ports 80/443/8080)"
systemctl stop unifi cloudkey-webui nginx php5-fpm mongodb freeradius 2>/dev/null || true
DEBIAN_FRONTEND=noninteractive apt-get -y purge unifi cloudkey-webui ubnt-unifi-setup \
  nginx-light nginx-common libnginx-mod-http-echo php5-fpm php5-cli php5-common php5-json \
  mongodb-server mongodb-clients openjdk-8-jre-headless jsvc libcommons-daemon-java java-common \
  ca-certificates-java freeradius freeradius-common freeradius-utils freeradius-ldap \
  libfreeradius2 ubnt-freeradius-setup bt-proxy bluez nodejs >/dev/null 2>&1 || true
DEBIAN_FRONTEND=noninteractive apt-get -y autoremove >/dev/null 2>&1 || true
for p in 80 443; do
  if ss -ltn | grep -q ":$p "; then echo "Warning: something still listens on port $p:"; ss -ltnp | grep ":$p "; fi
done

echo "== Installing WatchDog to /srv/watchdog"
mkdir -p /srv/watchdog
install -m 755 watchdog /srv/watchdog/watchdog.new
mv /srv/watchdog/watchdog.new /srv/watchdog/watchdog
install -m 644 watchdog.service /etc/systemd/system/watchdog.service
# keep whatever SSH keys are there now, so Setup's key list can never lock you out
mkdir -p /root/.ssh && chmod 700 /root/.ssh
[ -f /root/.ssh/authorized_keys.base ] || cp /root/.ssh/authorized_keys /root/.ssh/authorized_keys.base 2>/dev/null || true
systemctl daemon-reload
systemctl enable watchdog >/dev/null
systemctl restart watchdog
sleep 5
if (curl -s http://127.0.0.1/healthz || wget -qO- http://127.0.0.1/healthz) 2>/dev/null | grep -q woof; then
  IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
  echo "== Done. Open http://$IP/ to set a password and finish setup."
else
  echo "WatchDog didn't answer. Logs: journalctl -u watchdog -n 30" >&2; exit 1
fi
