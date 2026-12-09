# Installing WatchDog on a UniFi Cloud Key Gen1

About 15 minutes. You need the Cloud Key (model **UC-CK**, the original white one with a
microSD slot; the Gen2 and Gen2 Plus are different hardware and **not supported**), a
PoE port or its USB power, and a PC on the same network.

> ⚠️ This **removes the UniFi Network controller** from the Cloud Key. If it runs your
> network today, move your sites to another console first (or use a spare Cloud Key).
>
> **Undo:** a factory reset (hold the reset button about 10 seconds) puts the Cloud Key
> back exactly as Ubiquiti shipped it. Its system files are read-only underneath, so
> nothing here is permanent.

Commands below are for **Windows PowerShell**. Mac/Linux are the same apart from the
`type`/`Get-Content` bits.

## 1. Find it and log in

1. Plug it in and wait about 2 minutes. Find its IP in your UniFi client list or router
   (it's usually called `UniFi-CloudKey` or `UBNT`).
2. Log in over SSH:
   ```
   ssh root@<cloud-key-ip>
   ```
   Password: `ubnt` on a factory-reset Cloud Key. If it was set up before, it's the
   device SSH password from the old controller's settings. Factory reset if you don't know it.

## 2. Add your PC's SSH key

From your PC (a new PowerShell window). If the first command fails, run
`ssh-keygen -t ed25519` first and press Enter at every question.

```
Get-Content $env:USERPROFILE\.ssh\id_ed25519.pub | ssh root@<cloud-key-ip> "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

Check it worked: `ssh root@<cloud-key-ip>` should now log in **without** asking for a password.

## 3. Copy WatchDog over

Download these from the latest [release](https://github.com/LancerX7/unifi-watchdog/releases/latest)
into one folder: `watchdog-cloudkey-gen1`, `watchdog.service`, `setup.sh`, `ssh-keys-only.sh`.
In PowerShell, in that folder:

```
ssh root@<cloud-key-ip> "mkdir -p /tmp/wd"
scp watchdog-cloudkey-gen1 root@<cloud-key-ip>:/tmp/wd/watchdog
scp watchdog.service setup.sh ssh-keys-only.sh root@<cloud-key-ip>:/tmp/wd/
```

## 4. Install

```
ssh root@<cloud-key-ip> "sh /tmp/wd/setup.sh"
```

It removes the UniFi controller and its web pages, installs WatchDog as a service that
starts at boot, and checks it answers. It ends with `Done. Open http://<ip>/ …`.

## 5. Lock SSH down (recommended)

Everyone knows the Cloud Key's factory password, and this box's whole job is to sit there
looking tempting. Make SSH key-only:

```
ssh root@<cloud-key-ip> "sh /tmp/wd/ssh-keys-only.sh"
```

Then **open a new PowerShell window** and check `ssh root@<cloud-key-ip>` still gets in. To
let more PCs in later, use **Setup → PCs allowed to SSH in** on the WatchDog page.

## 6. Set it up

Open `http://<cloud-key-ip>/`, create a password, and fill in Setup. See
["After installing"](../README.md#after-installing) in the README.

In UniFi, give the Cloud Key a **fixed IP** (Client Devices → it → Settings), so its
address never changes. A **low one like `.2`** is best: scanners that count upwards hit it
before your real devices.

## The light

| Light | Means |
|---|---|
| Solid white | All good |
| Flashing white | Something needs checking: open the page. Also while WatchDog is starting or stopped |
| Off | No power, or the LED is turned off in the code |

## Updating

```
scp watchdog-cloudkey-gen1 root@<cloud-key-ip>:/srv/watchdog/watchdog.new
ssh root@<cloud-key-ip> "cd /srv/watchdog && mv watchdog watchdog.prev && mv watchdog.new watchdog && chmod 755 watchdog && systemctl restart watchdog"
```

Settings are kept. To roll back: `mv watchdog.prev watchdog` and restart.

## Troubleshooting

- **Page won't load:** `ssh root@<ip> "systemctl status watchdog; journalctl -u watchdog -n 30"`.
- **"Something still listens on port 80":** the controller's web server didn't uninstall;
  run `systemctl disable --now nginx` and re-run `setup.sh`.
- **Forgot the page password:** `ssh root@<ip>`, then run
  `sed -i 's/"hash": *"[^"]*"/"hash": ""/' /srv/watchdog/config.json && systemctl restart watchdog`.
  The next visit asks for a new one.
