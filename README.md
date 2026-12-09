# 🐕 WatchDog: a honeypot tripwire for UniFi networks

Got an old **UniFi Cloud Key Gen1** or **UniFi Security Gateway (USG 3P)** sitting in a
drawer? WatchDog turns it into a tripwire for your network.

It sits on your network looking like an ordinary, slightly juicy device: an old file
server with FTP, Telnet, SMB, SSH, RDP and VNC open. **None of those are real.** Nothing
legitimate on your network has any reason to touch them, so the moment something does
(a compromised PC scanning the network, a dodgy IoT gadget, someone poking around), WatchDog:

- 🔔 **barks**: an instant alert to **Microsoft Teams, Discord and/or Telegram**, naming the device from your UniFi client list
- 💡 **flashes its light**: solid white means all good, flashing white means go and look
- ⛔ **quarantines it** (optional): blocks the device's MAC address in your UniFi console straight away, at **every site** the console runs, whatever IP range it came from

Unblocking is one click on the dashboard.

It also keeps an eye on itself, your UniFi console and anything else you add (a NAS, a
Pi-hole, a web page), and alerts you when they go down and come back.

## What you get

- **A dashboard and Setup page** in the browser, password protected, with a cartoon dog
  who's happy when everything's fine. No config files to edit.
- **Decoys** on ports 21, 23, 445, 2222, 3389 and 5900 (change them in Setup). Fake
  banners, no login possible, the first thing the visitor sends is recorded.
- **UniFi integration** with an API key: names the device that tripped it, and blocks or
  unblocks it. Works with a UDM / UCG / Cloud Key Gen2+ or a self-hosted Network app,
  **one site or many**.
- **Alerts to Teams, Discord and Telegram**, any combination. Alerts queue and retry if
  the internet is down.
- **Maintenance mode** (mute the down alerts for a while; the tripwire stays armed).
- **Things to watch**: up/down checks for web pages, ports and DNS servers.
- **SSH key list** in Setup, with a step-by-step guide for adding PCs.
- **📄 Download .md**: one click gives you a file describing your box (no secrets) to hand
  to Claude when you want changes.

## Supported hardware

| Device | How it's done | Difficulty | Undo |
|---|---|---|---|
| **UniFi Cloud Key Gen1** (UC-CK) | Keeps Ubiquiti's own Linux. The UniFi controller is removed and WatchDog is installed | Easy: copy 3 files, run 1 script | Factory reset (reset button) |
| **UniFi Security Gateway** (USG 3P only) | Re-flashed with **OpenWrt**, stripped down to a plain Linux host: **no routing at all** | Advanced: you replace the firmware | Restore the backup image you make first |

On the USG only the **WAN port** is used; it behaves like a PC's network port. Both run
fine on PoE (the Cloud Key) or the USG's own power brick.

> ⚠️ **Not your live gear.** If the Cloud Key is the controller running your network, or
> the USG is your router, installing WatchDog removes that job from it. Use a spare.

## Install

### The easy way: ask Claude

If you use [Claude Code](https://claude.com/claude-code) (or another AI agent that can run
commands on your PC), point it at this repo:

> Hey Claude, see https://github.com/LancerX7/unifi-watchdog. I want that on my
> Cloud Key Gen1 at 192.168.1.50.

The repo's [CLAUDE.md](CLAUDE.md) tells it exactly how to do it safely: check the device,
make a backup, ask before anything that can't be undone, set up SSH keys, install and
check the result. You'll set the dashboard password yourself.

### By hand

- [Cloud Key Gen1 install guide](cloudkey-gen1/INSTALL.md)
- [USG 3P install guide](usg/INSTALL.md)

Prebuilt programs are on the [Releases](https://github.com/LancerX7/unifi-watchdog/releases)
page. To build it yourself: Go 1.27+, then `./build.sh` (or `build.ps1` on Windows).

## After installing

1. Open `http://<the box's IP>/` and **create a password**.
2. **Setup**: paste your UniFi console address and an API key (UniFi Network → Settings →
   Control Plane → Integrations), press *Test connection*. Add Teams, Discord or Telegram
   and press *Send test alert*.
3. Give the box a **fixed IP** in UniFi, and a boring hostname like `nas01` or `backup-srv`.
4. Run it with **auto-quarantine OFF for a few days**. Your own tools (network scanners,
   Home Assistant, monitoring, printer discovery) will probably poke the decoys: put their
   IPs in **Ignore**. Then turn quarantine on.

## Good to know

- **Real SSH is on port 22. The fake one is on 2222.** Logging in normally never trips it.
  Port-scanning the box, or opening `\\box` in Explorer, will. That's the point.
- **What it can see:** it only knows about connections made *to it*. Put it where an
  intruder would look: the main LAN, and optionally one per VLAN.
- **A device behind another router** shows up as that router's IP. WatchDog only blocks a
  MAC when it's certain (same subnet via ARP, or exactly one UniFi client with that IP);
  otherwise it alerts and asks you to check.
- **Passwords and keys** stay on the box (`/srv/watchdog/config.json`, readable by root
  only). The page password is stored as a salted PBKDF2 hash. Nothing phones home.
- The page is plain HTTP on your LAN. Don't expose it to the internet.

## Licence and credits

MIT: use it, change it, share it, no warranty. See [LICENSE](LICENSE).

Made by [LancerX7](https://github.com/LancerX7) with [Claude](https://claude.com). Built
because a perfectly good Cloud Key was about to go in the bin. Issues and pull requests welcome.
