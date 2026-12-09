package main

// The "Download .md" button: one Markdown file that tells another Claude session
// everything about this box: what it is, where its source lives and its live state.
// It never contains secrets (API keys, webhooks, password hash, cookie secret).

import (
	"crypto/sha256"
	embedpkg "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

//go:embed handoff.md
var handoffIntro string

var _ embedpkg.FS // (embed is used for handoff.md above)

const repoURL = "https://github.com/LancerX7/unifi-watchdog"

// ---- SSH keys (from Setup) ----

var sshKeyRe = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/=]{40,}( [^\r\n]{0,200})?$`)
var sshNameRe = regexp.MustCompile(`[^A-Za-z0-9 ._@()'-]`)

// SSHKey is one PC that may SSH in. Name is the user's label ("Sam's laptop").
type SSHKey struct {
	Name string `json:"name"`
	Key  string `json:"key"` // "ssh-ed25519 AAAA…" (the PC's own comment is dropped)
}

// parseSSHKey checks a pasted public key and returns "type base64" plus its fingerprint.
func parseSSHKey(s string) (string, string, string, error) {
	s = strings.Join(strings.Fields(s), " ")
	if !sshKeyRe.MatchString(s) {
		return "", "", "", errors.New("doesn't look like a public key (it should start ssh-ed25519 AAAA… or ssh-rsa AAAA…). Paste the .pub file, never the private key")
	}
	f := strings.SplitN(s, " ", 3)
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(blob) < 20 {
		return "", "", "", errors.New("the key text is damaged (bad base64): copy it again")
	}
	sum := sha256.Sum256(blob)
	comment := ""
	if len(f) == 3 {
		comment = f[2]
	}
	return f[0] + " " + f[1], "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), comment, nil
}

func sshFingerprint(k string) string {
	_, fp, _, err := parseSSHKey(k)
	if err != nil {
		return ""
	}
	return fp
}

// writeSSHKeys rebuilds authorized_keys = the keys that were there when WatchDog was
// installed (kept in authorized_keys.base, so nobody is locked out) + the ones from Setup.
func writeSSHKeys(keys []SSHKey) error {
	authKeys := authorizedKeysFile()
	base, err := os.ReadFile(authKeys + ".base")
	if errors.Is(err, os.ErrNotExist) {
		// first time: whatever is in authorized_keys now becomes the permanent base
		base, _ = os.ReadFile(authKeys)
		if err := os.MkdirAll(path.Dir(authKeys), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(authKeys+".base", base, 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("reading %s.base: %v", authKeys, err)
	}
	out := strings.TrimRight(string(base), "\n")
	if out != "" {
		out += "\n"
	}
	for _, k := range keys {
		out += k.Key + " " + strings.ReplaceAll(sshNameRe.ReplaceAllString(k.Name, ""), " ", "_") + "\n"
	}
	tmp := authKeys + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, authKeys)
}

// ---- the handoff document ----

func buildHandoff(cfg *Config, trip *Tripwire, store *Store) string {
	var b strings.Builder
	b.WriteString(handoffIntro)
	ni := netInfo()
	rel := ""
	if r, err := os.ReadFile("/etc/os-release"); err == nil && !isOpenWrt() {
		for _, l := range strings.Split(string(r), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				rel = strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), "'\"")
			}
		}
	}
	if r, err := os.ReadFile("/etc/openwrt_release"); err == nil {
		for _, l := range strings.Split(string(r), "\n") {
			if strings.HasPrefix(l, "DISTRIB_DESCRIPTION=") {
				rel = strings.Trim(strings.TrimPrefix(l, "DISTRIB_DESCRIPTION="), "'\"")
			}
		}
	}
	kern := readSys("/proc/sys/kernel/osrelease")
	fmt.Fprintf(&b, "\n## Live state (generated %s)\n\n", time.Now().Format("Mon 2 Jan 2006 15:04 MST"))
	fmt.Fprintf(&b, "- Name: **%s** · hostname `%s` · timezone %s · page port %d\n", cfg.Name, cfg.Hostname, cfg.Timezone, listenPort(cfg.Listen))
	fmt.Fprintf(&b, "- WatchDog %s on a **%s** · source %s\n", version, deviceModel(), repoURL)
	fmt.Fprintf(&b, "- OS: %s, kernel %s\n", orDash(rel), orDash(kern))
	fmt.Fprintf(&b, "- WAN: %s (%s) · gateway %s · MAC %s · link %v %s\n", orDash(ni.IP), cfg.Network.Mode, orDash(ni.Gateway), orDash(ni.MAC), ni.Link, ni.Speed)
	if cfg.Network.Mode == "static" {
		fmt.Fprintf(&b, "- Static settings: %s / %s gw %s dns %s\n", cfg.Network.IP, cfg.Network.Netmask, cfg.Network.Gateway, strings.Join(cfg.Network.DNS, ", "))
	}
	set := map[bool]string{true: "set (not shown)", false: "not set"}
	fmt.Fprintf(&b, "- Alerts: Teams %s · Discord %s · Telegram %s\n", set[cfg.TeamsWebhook != ""], set[cfg.DiscordWebhook != ""], set[cfg.Telegram.Token != ""])
	for _, m := range cfg.Monitors {
		extra := ""
		if m.needsSecret() || m.Type == "pihole" {
			extra = " · key/password " + set[m.Secret != ""]
		}
		if m.Ignore != "" {
			extra += " · ignoring " + m.Ignore
		}
		fmt.Fprintf(&b, "- Watching: \"%s\" %s %s%s\n", m.Name, m.Type, m.Target, extra)
	}
	if len(cfg.Unifi) == 0 {
		b.WriteString("- UniFi: NOT set up\n")
	}
	for _, u := range cfg.Unifi {
		scope := "all sites"
		if !u.AllSites {
			scope = "chosen sites: " + strings.Join(u.Sites, ", ")
		}
		fmt.Fprintf(&b, "- UniFi \"%s\": %s (self-hosted %v) · %s · API key %s\n", u.Name, u.URL, u.SelfHosted, scope,
			map[bool]string{true: "set (not shown)", false: "NOT set"}[u.APIKey != ""])
	}
	t := cfg.Tripwire
	var ports []string
	for p, s := range t.Ports {
		ports = append(ports, s+" "+p)
	}
	sort.Strings(ports)
	fmt.Fprintf(&b, "- Decoys: %s\n", strings.Join(ports, ", "))
	fmt.Fprintf(&b, "- Auto-quarantine: %v · ignore IPs: %s · never block: %s · flash %d min · re-alert after %d min\n",
		t.Quarantine, orDash(strings.Join(t.Ignore, ", ")), orDash(strings.Join(t.QuarantineExempt, ", ")), t.FlashMinutes, t.CooldownMinutes)
	if len(cfg.SSHKeys) == 0 {
		b.WriteString("- PCs allowed to SSH in (from Setup): none yet, only the original build keys\n")
	}
	for _, k := range cfg.SSHKeys {
		fmt.Fprintf(&b, "- PC allowed to SSH in: \"%s\" (%s)\n", k.Name, sshFingerprint(k.Key))
	}

	store.mu.Lock()
	b.WriteString("\n### Latest checks\n\n")
	for _, r := range store.results {
		st := "OK"
		if !r.OK {
			st = "DOWN"
			if !r.Critical {
				st = "info"
			}
		}
		fmt.Fprintf(&b, "- %s · %s / %s %s: %s\n", st, r.Group, r.Name, r.Value, r.Detail)
	}
	if store.maintLocked() {
		fmt.Fprintf(&b, "- Maintenance mode until %s (by %s)\n", store.maintUntil.Format("15:04"), store.maintBy)
	}
	store.mu.Unlock()

	if snap := trip.Snapshot(); snap != nil {
		if q, ok := snap["quarantined"].([]Quarantined); ok && len(q) > 0 {
			b.WriteString("\n### Quarantined right now\n\n")
			for _, x := range q {
				fmt.Fprintf(&b, "- %s %s (%s) blocked at %d sites since %s, after %s\n", x.Device, x.MAC, x.IP, x.Sites, x.At.Format("2 Jan 15:04"), x.Reason)
			}
		}
		if hits, ok := snap["hits"].([]TripHit); ok {
			fmt.Fprintf(&b, "\n### Recent tripwire hits (%d)\n\n", len(hits))
			for i, h := range hits {
				if i == 15 {
					break
				}
				fmt.Fprintf(&b, "- %s · %s %s (%s) → %s %s\n", h.Time.Format("2 Jan 15:04"), h.Device, h.IP, orDash(h.MAC), h.Service, h.Port)
			}
		}
	}

	fmt.Fprintf(&b, "\n## Source\n\nThe code isn't included here: it's at %s. Check out tag `%s` to see exactly what this box runs, and read CLAUDE.md there before changing anything.\n", repoURL, version)
	return b.String()
}
