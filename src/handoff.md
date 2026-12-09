# WatchDog: handoff for Claude

This file was downloaded from a WatchDog box (the **📄 Download .md** button on its
dashboard). The person who gave it to you owns the box and wants help with it: a change,
a fix, an upgrade or an explanation. The "Live state" section below is current as of the
moment it was downloaded. It contains **no secrets** (API keys, webhooks and the page
password are never included).

## What WatchDog is

An open-source **honeypot tripwire for UniFi networks**:
https://github.com/LancerX7/unifi-watchdog. It runs on an old **UniFi Cloud Key Gen1**
or **UniFi Security Gateway (USG 3P)** that has been wiped and repurposed. It sits on the
network as **one ordinary host**, opens fake services (decoys) that nothing legitimate
should ever touch, and when something touches one it:

1. sends an alert to **Teams, Discord and/or Telegram**,
2. flashes the white LED (solid white = all good, flashing white = needs checking),
3. optionally (**auto-quarantine**) blocks that device's MAC in the UniFi console, at every site.

It also watches its own health, the UniFi console and any "Things to watch" added in Setup,
and has a password-protected dashboard and Setup page.

## Before you change anything

1. Clone the repo and check out the tag shown in "Live state" (the exact version running).
2. Read **CLAUDE.md** in the repo: it has the rules (it is never a router, ask before
   anything hard to undo, never print secrets) and how to build and deploy.
3. Settings belong on the Setup page, not in hand-edited files. `/srv/watchdog/config.json`
   holds the secrets: never print it or copy it off the box.

## Quick reference

- Files on the box: `/srv/watchdog/` (`watchdog` program, `config.json`, `state.json`, `tripwire.json`).
- Service: Cloud Key `systemctl restart watchdog` / `journalctl -u watchdog`;
  USG `/etc/init.d/watchdog restart` / `logread -e watchdog`.
- One check sweep, printed: `/srv/watchdog/watchdog -config /srv/watchdog/config.json -once`
- Deploy a new build: upload as `watchdog.new`, then `mv` it over `watchdog` and restart
  (a running binary can't be overwritten). The USG needs `scp -O`.
