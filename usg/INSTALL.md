# Installing WatchDog on a UniFi Security Gateway (USG 3P)

About 45 minutes. **This replaces the USG's firmware**, so read it all first.

You need:
- a **USG 3P** (the small 3-port one: WAN, LAN1, VOIP). The USG Pro 4, UXG and UDM are
  different hardware and **not supported**;
- a PC with an Ethernet port (a USB adapter is fine) and about 4 GB free for the backup;
- a network cable to plug the USG into your network afterwards.

> ⚠️ **It stops being a router.** After this the USG is a plain Linux box running
> [OpenWrt](https://openwrt.org) with everything router-ish removed: no routing, NAT,
> DHCP server or firewall, and only the WAN port is used. If it's your live router, your
> internet goes down. Use a spare.
>
> **Undo:** step 2 makes a full image of the USG's internal USB stick. Restoring it puts the
> stock UniFi firmware back (see the end).

Why OpenWrt: it's the only maintained Linux for the USG's Cavium Octeon chip. Ubiquiti's
firmware is a 2013-era Debian. OpenWrt is used here as a plain Linux, nothing more.

Commands are for **Git Bash** on Windows, or Terminal on Mac/Linux. Step 2 must not run
in Windows PowerShell 5, which corrupts binary data in pipes.

## 1. Factory reset and connect

1. Power the USG on, wait 2 minutes, then hold **reset** for about 10 seconds until the
   light flashes. Wait 3 minutes.
2. Plug your PC into **LAN1**. Your PC gets a 192.168.1.x address from the USG.
3. Log in: `ssh ubnt@192.168.1.1`, password `ubnt`. Type `exit`.

## 2. Back up the stock firmware (don't skip this)

```
ssh ubnt@192.168.1.1 "sudo dd if=/dev/sda bs=1M 2>/dev/null" | gzip -1 > usg-stock-backup.img.gz
```

Takes 5 to 15 minutes. The result should be several hundred MB to 1.5 GB. Check the start
of the disk matches:

```
ssh ubnt@192.168.1.1 "sudo dd if=/dev/sda bs=1M count=300 2>/dev/null | md5sum"
gzip -dc usg-stock-backup.img.gz | head -c 314572800 | md5sum
```

The two checksums must be identical. Keep this file somewhere safe.

## 3. Download OpenWrt

From https://downloads.openwrt.org/releases/, choose the newest **25.12.x** release, then
`targets/octeon/generic/`. Download
`openwrt-25.12.x-octeon-generic-ubnt_unifi-usg-squashfs-sysupgrade.tar` and check its
SHA256 against the `sha256sums` file in the same folder (`sha256sum <file>`).

## 4. Flash it

```
scp openwrt-*-ubnt_unifi-usg-squashfs-sysupgrade.tar ubnt@192.168.1.1:/tmp/owrt.tar
ssh ubnt@192.168.1.1
```

On the USG:

```
cd /tmp && tar xf owrt.tar && cd sysupgrade-ubnt,usg && ls
```

You should see `kernel` and `root`. Then, **all in one go**:

```
sudo sh -c '
set -e
mkdir -p /tmp/boot && mount -t vfat /dev/sda1 /tmp/boot
mv /tmp/boot/vmlinux.64 /tmp/boot/vmlinux.64.previous
mv /tmp/boot/vmlinux.64.md5 /tmp/boot/vmlinux.64.md5.previous
cp kernel /tmp/boot/vmlinux.64
md5sum /tmp/boot/vmlinux.64 | cut -f1 -d" " > /tmp/boot/vmlinux.64.md5
sync; cmp kernel /tmp/boot/vmlinux.64 && echo kernel-ok
umount /tmp/boot
dd if=root of=/dev/sda2 bs=4096 conv=fsync
sync; echo rebooting
(sleep 1; echo s > /proc/sysrq-trigger; echo b > /proc/sysrq-trigger) &
'
```

You'll see `kernel-ok` and `rebooting`. Wait 2 to 3 minutes.

## 5. First login to OpenWrt

OpenWrt is now on LAN1 at 192.168.1.1, with **no root password** for now. The USG's identity
changed, so clear the old SSH fingerprint first:

```
ssh-keygen -R 192.168.1.1
ssh root@192.168.1.1
```

From your PC, install your SSH key (create one with `ssh-keygen -t ed25519` if you have none):

```
cat ~/.ssh/id_ed25519.pub | ssh root@192.168.1.1 "cat > /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys"
```

## 6. Install WatchDog

Download from the latest [release](https://github.com/LancerX7/unifi-watchdog/releases/latest):
`watchdog-usg`, `watchdog.init`, `99-timesync.hotplug` and `firstboot.sh`. Then:

```
ssh root@192.168.1.1 "mkdir -p /srv/watchdog /etc/hotplug.d/iface"
scp -O watchdog-usg root@192.168.1.1:/srv/watchdog/watchdog
scp -O watchdog.init root@192.168.1.1:/etc/init.d/watchdog
scp -O 99-timesync.hotplug root@192.168.1.1:/etc/hotplug.d/iface/99-timesync
scp -O firstboot.sh root@192.168.1.1:/tmp/firstboot.sh
ssh root@192.168.1.1 "chmod 755 /srv/watchdog/watchdog /etc/init.d/watchdog && sh /tmp/firstboot.sh && /etc/init.d/watchdog enable"
```

(`scp -O` is needed: OpenWrt has no SFTP.) `firstboot.sh` removes the web UI, router
firewall, DHCP/DNS servers, PPPoE and NAT, turns forwarding off for good, makes SSH
key-only, and deletes the LAN side. It refuses to run if step 5's key is missing. It ends
with `firstboot-done`.

## 7. Move it to your network

1. `ssh root@192.168.1.1 reboot`.
2. Move the cable: **USG WAN port → your network** (a switch port). LAN1 and VOIP stay empty.
3. Find its new IP in UniFi: a client called **watchdog**. Give it a **fixed IP** there,
   ideally a **low one like `.2`** (scanners that count upwards hit it first).
4. Open `http://<its-ip>/`, create a password and fill in Setup (see the
   [README](../README.md#after-installing)). The Network card can set a static IP too.

## The light

| Light | Means |
|---|---|
| Solid white | All good |
| Flashing white | Something needs checking: open the page. Also while WatchDog is starting |
| Blue | Never used by WatchDog |

## Updating

```
scp -O watchdog-usg root@<ip>:/srv/watchdog/watchdog.new
ssh root@<ip> "cd /srv/watchdog && mv watchdog watchdog.prev && mv watchdog.new watchdog && chmod 755 watchdog && /etc/init.d/watchdog restart"
```

Logs: `ssh root@<ip> "logread -e watchdog"`.

## Going back to the stock firmware

Write the backup back over the whole stick from OpenWrt, then power-cycle:

```
gzip -dc usg-stock-backup.img.gz | ssh root@<ip> "dd of=/dev/sda bs=1M conv=fsync && echo done"
```

When it prints `done`, pull the power and plug it back in. If anything goes wrong, the
UniFi recovery mode (hold reset while powering on, then TFTP a USG firmware) also brings it
back. The restore hasn't been tested by the author yet, so keep the backup file safe.

## Notes

- **No battery clock.** Time is set over the internet at boot (about a minute) and re-synced hourly.
- **The other ports are off.** Using LAN1 as a backup port is possible (Linux bonding,
  active-backup) but isn't set up.
- Upgrading OpenWrt itself (`sysupgrade`) keeps `/srv/watchdog/` and the SSH keys.
