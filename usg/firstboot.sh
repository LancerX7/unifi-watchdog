#!/bin/sh
# Turns a FRESH OpenWrt install on the USG into the WatchDog box: a plain single-port
# Linux host, NOT a router. Run once as root after flashing, then copy in
# /srv/watchdog/watchdog, /etc/init.d/watchdog and /etc/hotplug.d/iface/99-timesync,
# and run: /etc/init.d/watchdog enable && reboot
set -e

# Refuse to lock the owner out: SSH goes key-only below, so a key must already be in place.
if ! grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-)' /etc/dropbear/authorized_keys 2>/dev/null; then
  echo "STOP: put your PC's public key in /etc/dropbear/authorized_keys first (see INSTALL.md)." >&2
  exit 1
fi

# --- remove everything router-ish (web UI, router firewall, DHCP/DNS servers, PPPoE, NAT) ---
apk del luci luci-ssl luci-light luci-base luci-mod-admin-full luci-mod-network luci-mod-status \
  luci-mod-system luci-app-firewall luci-app-package-manager luci-app-attendedsysupgrade \
  luci-theme-bootstrap luci-proto-ipv6 luci-proto-ppp luci-lib-uqr rpcd-mod-luci uhttpd \
  uhttpd-mod-ubus liblucihttp-ucode liblucihttp0 px5g-mbedtls attendedsysupgrade-common \
  firewall4 nftables-json dnsmasq odhcpd-ipv6only ppp ppp-mod-pppoe kmod-pppoe kmod-pppox \
  kmod-ppp kmod-slhc kmod-nft-nat kmod-nf-nat kmod-nft-offload kmod-nf-flow kmod-nft-fib \
  kmod-nft-core kmod-nf-reject kmod-nf-reject6 kmod-nf-log kmod-nf-log6 kmod-nf-conntrack6 \
  kmod-nf-conntrack kmod-nfnetlink >/dev/null 2>&1 || true
rm -f /etc/config/luci /etc/config/uhttpd /etc/config/attendedsysupgrade /etc/config/firewall /etc/config/dhcp

# --- no forwarding, ever ---
cat > /etc/sysctl.d/99-no-routing.conf <<'EOS'
net.ipv4.ip_forward=0
net.ipv6.conf.all.forwarding=0
net.ipv6.conf.default.forwarding=0
EOS
sysctl -q -p /etc/sysctl.d/99-no-routing.conf

# --- SSH: keys only (put keys in /etc/dropbear/authorized_keys FIRST) ---
uci set dropbear.@dropbear[0].PasswordAuth='off'
uci set dropbear.@dropbear[0].RootPasswordAuth='off'
uci commit dropbear
cp /etc/dropbear/authorized_keys /etc/dropbear/authorized_keys.base

# --- system ---
uci set system.@system[0].hostname='watchdog'
uci set system.@system[0].zonename='UTC'   # change it on WatchDog's Setup page
uci set system.@system[0].timezone='UTC0'
uci set system.ntp.enable_server='0'
uci commit system

# --- network: ONLY the WAN port (eth0), DHCP client. LAN1/VOIP get no config ---
uci -q delete network.lan || true
uci -q delete network.@device[0] || true
uci -q delete network.globals.ula_prefix || true
uci set network.wan.hostname='watchdog'
uci commit network

# --- time: no battery clock, so keep re-syncing (hotplug script restarts sysntpd on WAN up) ---
grep -q ntpd /etc/crontabs/root 2>/dev/null || echo "17 * * * * /usr/sbin/ntpd -n -q -p 0.openwrt.pool.ntp.org -p 1.openwrt.pool.ntp.org >/dev/null 2>&1" >> /etc/crontabs/root
/etc/init.d/cron enable

# --- keep WatchDog's files across OpenWrt upgrades ---
grep -q '^/srv/watchdog/' /etc/sysupgrade.conf || echo '/srv/watchdog/' >> /etc/sysupgrade.conf
grep -q 'authorized_keys.base' /etc/sysupgrade.conf || echo '/etc/dropbear/authorized_keys.base' >> /etc/sysupgrade.conf
echo firstboot-done
