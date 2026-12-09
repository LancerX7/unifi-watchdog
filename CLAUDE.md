# CLAUDE.md: deploying and changing WatchDog

You're probably here because someone said "see this repo, I want it on my device". This
file tells you how to do that safely. Read it all, then the install guide for their device:
[cloudkey-gen1/INSTALL.md](cloudkey-gen1/INSTALL.md) or [usg/INSTALL.md](usg/INSTALL.md).

## Rules (don't break these)

1. **It is never a router.** WatchDog is one ordinary host on the network. Never add
   routing, NAT, a DHCP/DNS server, a firewall/web UI (LuCI), or enable the USG's other ports.
2. **Ask before anything hard to undo:** removing the UniFi controller, flashing the USG,
   making SSH key-only, overwriting anything. Say plainly what will happen and how to undo it.
3. **Check it's the right device and a spare.** Confirm the model over SSH (below). Ask
   whether it's their *live* controller (Cloud Key) or *live* router (USG). If it is, stop:
   installing WatchDog takes that job away and can take their network down.
4. **Back up first.** On the USG the full stick image (usg/INSTALL.md step 2) is required
   and must be verified before flashing. On the Cloud Key a factory reset is the backup.
5. **Never lock the owner out.** Install and test the owner's SSH key before turning
   passwords off. Keep the session open while testing a new login.
6. **Secrets stay on the box.** Never print, copy or commit `/srv/watchdog/config.json`
   (API key, webhooks, password hash). Don't ask the user to paste their UniFi API key or
   webhooks to you: they type them into the Setup page themselves.
7. **The user sets the dashboard password**, in their browser. Don't set it for them.
8. **Don't trip the decoys from the user's PC** (ports 21, 23, 445, 2222, 3389, 5900, 8443 on the
   box), especially once auto-quarantine is on: it blocks that PC off the network.
   Real SSH is port 22, the page is port 80: both are safe.

## Deploying: the flow

1. **Find out:** which device (Cloud Key Gen1 or USG 3P), its IP, whether it's a spare,
   their OS (Windows PowerShell / Git Bash, Mac, Linux), and whether they have an SSH key
   (`~/.ssh/id_ed25519.pub`).
2. **Identify it** over SSH (the factory password is `ubnt`; ask the user to type it if the
   tool can't prompt, or have them run `ssh-copy-id`/the key command from the guide):
   - Cloud Key Gen1: `cat /usr/lib/version` starts with `UCK.` (e.g. `UCK.mtk7623.v1.1.19…`).
   - USG 3P (stock): `cat /proc/cpuinfo` shows `Cavium Octeon+`, `show version` shows `UniFi-Gateway-3`.
   - Anything else: **stop**. It isn't supported.
3. **Get the program.** Prefer the release binaries
   (`https://github.com/LancerX7/unifi-watchdog/releases/latest`: `watchdog-cloudkey-gen1`
   or `watchdog-usg`, plus the device's scripts). Check them against `SHA256SUMS`.
   Building yourself is fine too (see below).
4. **Follow the install guide step by step.** Tell the user what each step does before
   running it, and stop to ask at the points marked ⚠️.
5. **Check it:**
   - `curl http://<ip>/healthz` returns `woof`.
   - `/srv/watchdog/watchdog -config /srv/watchdog/config.json -once` prints a sweep
     (UniFi and alerts say "not set up yet" until Setup is done; that's fine).
   - The LED is solid white (ask the user to look).
   - Opening `http://<ip>/` shows "create a password".
6. **Hand over:** tell the user to open the page, create the password, then add the UniFi
   console + API key and at least one alert destination, press *Test connection* and
   *Send test alert*, and give the box a fixed IP in UniFi: suggest a **low address (`.2` to `.10`)**, so scanners
   that sweep upwards hit it before real devices (README "Where to put it"). Recommend quarantine OFF for a
   few days first (README "After installing").

## Building

Go 1.27+. `./build.sh` (or `build.ps1`) runs `go vet` and builds both:

| Device | GOOS/GOARCH | Notes |
|---|---|---|
| Cloud Key Gen1 | `linux/arm`, `GOARM=7` | MediaTek MT7623, kernel 3.10, Debian 8, systemd |
| USG 3P | `linux/mips64`, `GOMIPS64=softfloat` | Cavium Octeon+, **big-endian, no FPU**, OpenWrt 25.12, procd |

`CGO_ENABLED=0` always (static binary). Run `go test ./...` in `src/` before a release. The
version shown on the page comes from `-ldflags "-X main.version=vX.Y.Z"`.

## Code map (`src/`)

- `main.go`: config, check sweeps (every 30 s), result store with mutes and maintenance
  mode, LED, login (PBKDF2 + signed cookie, lockout after 5 tries), settings API, HTTP server.
- `tripwire.go`: decoy listeners (fake banners, 8 s, 512 bytes), hit log, cooldown, quarantine.
- `webdecoy.go`: the "Web" decoy, a generic fake sign-in page (HTTP + HTTPS on one port,
  self-signed cert). Records the username tried and the password's LENGTH only: never store
  or log a password.
- `unifi.go`: UniFi API with an API key (`X-API-KEY`). One console, all or chosen sites.
  `locate()` finds the MAC for a hit (ARP if same subnet, else a *unique* client match
  across sites; never guesses). Quarantine = `cmd/stamgr block-sta` at every watched site.
- `alerts.go`: Teams (Adaptive Card), Discord (embed), Telegram (Bot API, HTML). One queue
  per destination with retry and rate-limit handling.
- `monitors.go`: "Things to watch" (web page, port, DNS) and the shared monitor plumbing.
  Monitor secrets (tokens, keys, passwords) are never sent to the browser; a blank box on
  save keeps the saved one (matched by type + address).
- `integrations.go`: Proxmox (API token, `cluster/resources`), Pi-hole v6 (`/api/auth`
  session reused, `/api/stats/summary`, `/api/dns/blocking`), Unraid **beta** (GraphQL
  `/graphql`, `x-api-key`, VIEWER role). The Unraid code is written from the published
  schema and covered by fake-server tests only: if a user has an Unraid box, real-world
  results are very welcome.
- `platform.go`: Cloud Key vs USG differences (model, network interface, SSH key file, hostname/timezone).
- `handoff.go` + `handoff.md`: the **📄 Download .md** file (live state, no secrets).
- `web/`: dashboard, setup and login pages, embedded into the binary.

Platform gotchas: `/proc/net/route` is in the CPU's byte order (use `binary.NativeEndian`;
the USG is big-endian). The USG has no battery clock (time sync is restarted when WAN comes up and re-run hourly).
Cloud Key root is an overlay on a read-only image (a factory reset wipes everything).
The program exits on purpose after Setup is saved, and the service manager restarts it.

When editing Go in Git Bash, don't pipe Python or sed scripts containing `\n` through a
heredoc: they turn into real newlines inside Go strings. Use real file edits.

## Pi-hole

Don't add a "install Pi-hole" feature: it's fragile on the Cloud Key (Debian 8, kernel
3.10) and impossible on the USG (no Pi-hole build for its CPU). The supported route is the
Pi-hole monitor type. [cloudkey-gen1/PIHOLE.md](cloudkey-gen1/PIHOLE.md) documents the manual,
unsupported way. Only follow it if the user asks, and warn them about step 7 (re-run
`setcap` after every Pi-hole update).

## Updating someone's box

If the user gives you a `watchdog-handoff-*.md` from their dashboard, it shows the version
they're running and their settings (no secrets). Check out that tag, make the change, build,
then deploy: upload as `/srv/watchdog/watchdog.new`, `mv` it over `watchdog` (keep
`watchdog.prev`), restart (`systemctl restart watchdog` on the Cloud Key,
`/etc/init.d/watchdog restart` on the USG; the USG needs `scp -O`).
