# Advanced, unsupported: Pi-hole on the Cloud Key too

The author's Cloud Key runs WatchDog **and** a backup [Pi-hole](https://pi-hole.net). This
is how that was done. It works, but read the downsides first.

> ⚠️ **Why it isn't a button in WatchDog:**
> - The Cloud Key's software is old (Debian 8 from 2015, Linux 3.10). Pi-hole v6 doesn't
>   officially support it, so it needs **four workarounds** (below).
> - **After every Pi-hole update, one of them must be re-done** (step 7), or Pi-hole stops
>   starting. Pi-hole updates are your job, not WatchDog's.
> - A tripwire box that your whole network depends on for DNS is a trade-off. Run it as a
>   **second/backup** Pi-hole, with your main one elsewhere, so a hiccup here doesn't take
>   your internet down.
> - **USG: not possible.** Pi-hole has no build for the USG's processor.
>
> Last known working: Pi-hole Core 6.6, Web 6.6.1, FTL 6.9 (December 2026). If a newer
> installer differs, step 5 may need adjusting. Undo everything with a factory reset.

Do this **after** WatchDog is installed, as root on the Cloud Key (`ssh root@<cloud-key-ip>`).

## 1. Free up port 53

```
systemctl disable --now systemd-resolved
rm -f /etc/resolv.conf
printf 'nameserver 127.0.0.1\nnameserver 1.1.1.1\n' > /etc/resolv.conf
```

## 2. Point apt at the Debian archive

Debian 8 has moved to the archive, and its release files have expired dates:

```
cp -a /etc/apt/sources.list /root/sources.list.backup
cat > /etc/apt/sources.list <<'EOF'
deb http://archive.debian.org/debian/ jessie main contrib non-free
deb http://archive.debian.org/debian-security/ jessie/updates main contrib non-free
EOF
echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99archive
rm -f /etc/apt/sources.list.d/*.list
apt-get update
```

## 3. A `setpriv` stand-in

Pi-hole uses `setpriv`, which Debian 8 doesn't have. This small script does the one thing
Pi-hole needs from it:

```
cat > /usr/bin/setpriv <<'EOF'
#!/bin/sh
# Minimal setpriv stand-in for Debian 8 (util-linux here lacks setpriv).
# Supports only the form Pi-hole uses: --reuid=U --regid=G --init-groups -- CMD...
u=; g=; ig=0
while [ $# -gt 0 ]; do
  case "$1" in
    --reuid=*) u=${1#*=} ;;
    --regid=*) g=${1#*=} ;;
    --init-groups) ig=1 ;;
    --) shift; break ;;
    *) echo "setpriv shim: unsupported option $1" >&2; exit 1 ;;
  esac; shift
done
[ -n "$u" ] && [ -n "$g" ] || { echo "setpriv shim: need --reuid and --regid" >&2; exit 1; }
cwd=$(pwd)
if [ "$ig" = 1 ]; then grp=$(id -Gn "$u" | tr ' ' ','); else grp=$g; fi
exec chroot --userspec="$u:$g" --groups="$grp" / /bin/sh -c 'cd "$0" 2>/dev/null || cd /; exec "$@"' "$cwd" "$@"
EOF
chmod 755 /usr/bin/setpriv
```

## 4. Settings before installing

WatchDog already uses port 80, so Pi-hole's web page goes on **8080**:

```
mkdir -p /etc/pihole
cat > /etc/pihole/pihole.toml <<'EOF'
[dns]
  upstreams = ["1.1.1.1", "1.0.0.1"]
[webserver]
  port = "8080o,[::]:8080o"
EOF
```

## 5. Install Pi-hole with a patched installer

Two lines of the official installer use options Debian 8's `dpkg` doesn't have:

```
curl -sSL https://install.pi-hole.net -o /root/install-jessie.sh
sed -i 's/dpkg-deb --build --root-owner-group /dpkg-deb --build /; s#eval "${PKG_INSTALL}" "/tmp/pihole-meta.deb"#dpkg -i /tmp/pihole-meta.deb#' /root/install-jessie.sh
grep -c 'dpkg -i /tmp/pihole-meta.deb' /root/install-jessie.sh   # must print 1
PIHOLE_SKIP_OS_CHECK=true TERM=xterm bash /root/install-jessie.sh --unattended
```

If it stops complaining about missing packages, run `apt-get -f install -y` and re-run
the last line.

## 6. Make Pi-hole's service work on the old kernel

```
mkdir -p /etc/systemd/system/pihole-FTL.service.d
cat > /etc/systemd/system/pihole-FTL.service.d/kernel310.conf <<'EOF'
# Cloud Key Gen1 compatibility (kernel 3.10, systemd 230):
# - no ambient capabilities before kernel 4.3 -> file caps on the binary
# - no "+" exec prefix before systemd 231 -> PermissionsStartOnly runs pre/post as root
# After ANY Pi-hole/FTL update re-run:
#   setcap cap_chown,cap_net_bind_service,cap_net_admin,cap_net_raw,cap_sys_nice,cap_sys_time+eip /usr/bin/pihole-FTL
[Service]
AmbientCapabilities=
PermissionsStartOnly=true
ExecStartPre=
ExecStartPre=/opt/pihole/pihole-FTL-prestart.sh
ExecStopPost=
ExecStopPost=/opt/pihole/pihole-FTL-poststop.sh
EOF
```

## 7. Give Pi-hole its permissions (and again after every update)

```
setcap cap_chown,cap_net_bind_service,cap_net_admin,cap_net_raw,cap_sys_nice,cap_sys_time+eip /usr/bin/pihole-FTL
systemctl daemon-reload && systemctl restart pihole-FTL
```

> 🔁 **After any `pihole -up`, run this step again.** If you forget, Pi-hole fails to start
> with `218/CAPABILITIES` in `systemctl status pihole-FTL`.

## 8. Check it

```
systemctl is-active pihole-FTL          # active
dig @127.0.0.1 example.com +short       # an IP address
dig @127.0.0.1 doubleclick.net +short   # 0.0.0.0 (blocked)
```

The Pi-hole admin page is at `http://<cloud-key-ip>:8080/admin/`. Set its password with `pihole setpassword`.

Then add it to WatchDog: **Setup → Things to watch → Pi-hole**, address
`http://<cloud-key-ip>:8080`, with the password or an app password. WatchDog then alerts
you if Pi-hole stops answering, for example after an update when you've forgotten step 7.

Finally, hand it out as DNS: in UniFi, set the network's DHCP DNS servers to your **main**
Pi-hole first and this one second.
