package main

// "Things to watch": checks added on the Setup page. Simple ones share a "Things to watch"
// card; the integrations (Proxmox, Pi-hole, Unraid) each get a card of their own.
//
//   http     URL answers with a status below 400   e.g. https://192.168.1.20/
//   tcp      host:port answers                     e.g. 192.168.1.10:445
//   dns      a DNS server answers a lookup         e.g. 192.168.1.8 (or "192.168.1.8 nas.home")
//   proxmox  node + every VM/container (API token, read-only)     see integrations.go
//   pihole   answering, blocking, stats (password optional)       see integrations.go
//   unraid   array, disks, parity, Docker, VMs (API key, BETA)    see integrations.go

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Monitor struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Target string `json:"target"`
	// Secret: Proxmox API token, Pi-hole password or Unraid API key. Never sent to the
	// browser or put in the handoff.
	Secret string `json:"secret,omitempty"`
	// Ignore: VM IDs / names (Proxmox, Unraid) or container names (Unraid) whose being
	// stopped is fine, comma-separated.
	Ignore string `json:"ignore,omitempty"`
}

func (m Monitor) id() string { return "mon:" + m.Type + ":" + m.Target }

// needsSecret: types that can't work without one.
func (m Monitor) needsSecret() bool { return m.Type == "proxmox" || m.Type == "unraid" }

var pveTokenRe = regexp.MustCompile(`^[^@\s]+@[^!\s]+![^=\s]+=[0-9a-fA-F-]{36}$`)

func validateMonitor(m Monitor) (Monitor, error) {
	m.Name, m.Target, m.Type = strings.TrimSpace(m.Name), strings.TrimSpace(m.Target), strings.ToLower(strings.TrimSpace(m.Type))
	m.Secret, m.Ignore = strings.TrimSpace(m.Secret), strings.TrimSpace(m.Ignore)
	if m.Name == "" {
		m.Name = m.Target
	}
	if len(m.Name) > 40 {
		m.Name = m.Name[:40]
	}
	if len(m.Ignore) > 300 {
		return m, fmt.Errorf("%q: the ignore list is too long", m.Name)
	}
	switch m.Type {
	case "tcp":
		host, port, err := net.SplitHostPort(m.Target)
		if p, _ := strconv.Atoi(port); err != nil || host == "" || p < 1 || p > 65535 {
			return m, fmt.Errorf("%q: Port checks need host:port, e.g. 192.168.1.10:445", m.Name)
		}
	case "http", "proxmox", "unraid", "pihole":
		if m.Type == "proxmox" && !strings.Contains(m.Target, "://") {
			m.Target = "https://" + m.Target
		}
		if !strings.HasPrefix(m.Target, "http://") && !strings.HasPrefix(m.Target, "https://") {
			m.Target = "http://" + m.Target
		}
		u, err := url.Parse(m.Target)
		if err != nil || u.Host == "" {
			return m, fmt.Errorf("%q: needs an address, e.g. https://192.168.1.20/", m.Name)
		}
		if u.User != nil {
			return m, fmt.Errorf("%q: don't put a username or password in the address", m.Name)
		}
		switch m.Type {
		case "proxmox":
			if u.Port() == "" {
				u.Host += ":8006"
			}
			m.Target = u.Scheme + "://" + u.Host
		case "unraid":
			m.Target = u.Scheme + "://" + u.Host
		case "pihole":
			m.Target = u.Scheme + "://" + u.Host
			if net.ParseIP(u.Hostname()) == nil {
				return m, fmt.Errorf("%q: give the Pi-hole's IP address (e.g. 192.168.1.8), so its DNS can be tested directly", m.Name)
			}
		}
	case "dns":
		f := strings.Fields(m.Target)
		if len(f) == 0 || len(f) > 2 || net.ParseIP(f[0]) == nil {
			return m, fmt.Errorf("%q: DNS checks need the server's IP, optionally followed by a name to look up", m.Name)
		}
	default:
		return m, fmt.Errorf("%q: unknown type %q", m.Name, m.Type)
	}
	switch m.Type {
	case "proxmox":
		if m.Secret != "" && !pveTokenRe.MatchString(m.Secret) {
			return m, fmt.Errorf("%q: the Proxmox token should look like watchdog@pve!monitor=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", m.Name)
		}
	case "unraid":
		if m.Secret != "" && (len(m.Secret) < 16 || len(m.Secret) > 200 || strings.ContainsAny(m.Secret, " \t\r\n")) {
			return m, fmt.Errorf("%q: that doesn't look like an Unraid API key", m.Name)
		}
	case "pihole":
		if len(m.Secret) > 200 {
			return m, fmt.Errorf("%q: password too long", m.Name)
		}
	default:
		m.Secret, m.Ignore = "", ""
	}
	return m, nil
}

// ignoreSet splits "101, 102,Plex" into a lower-cased set.
func ignoreSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Split(s, ",") {
		if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
			out[f] = true
		}
	}
	return out
}

func checkMonitor(ctx context.Context, m Monitor) []Result {
	switch m.Type {
	case "proxmox":
		return checkProxmox(ctx, m)
	case "pihole":
		return checkPihole(ctx, m)
	case "unraid":
		return checkUnraid(ctx, m)
	}
	return []Result{checkSimple(ctx, m)}
}

func checkSimple(ctx context.Context, m Monitor) Result {
	r := Result{ID: m.id(), Group: "Things to watch", Name: m.Name, Critical: true}
	t := time.Now()
	var err error
	switch m.Type {
	case "tcp":
		var c net.Conn
		c, err = (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", m.Target)
		if err == nil {
			c.Close()
			r.Detail = m.Target + " answers"
		}
	case "http":
		r.Link = m.Target
		var req *http.Request
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, m.Target, nil)
		if err == nil {
			var resp *http.Response
			resp, err = httpc.Do(req)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode >= 400 {
					err = fmt.Errorf("HTTP %d", resp.StatusCode)
				} else {
					r.Detail = fmt.Sprintf("%s · HTTP %d", m.Target, resp.StatusCode)
				}
			}
		}
	case "dns":
		f := strings.Fields(m.Target)
		name := "example.com"
		if len(f) == 2 {
			name = f[1]
		}
		var ips []string
		ips, _, err = lookup(ctx, f[0], name)
		if err == nil && len(ips) == 0 {
			err = errors.New("no answer")
		}
		if err == nil {
			r.Detail = fmt.Sprintf("%s → %s", name, ips[0])
		}
	}
	r.Latency = time.Since(t).Milliseconds()
	if err != nil {
		r.Detail = m.Target + " — " + shortErr(err)
		return r
	}
	r.OK = true
	r.Value = fmt.Sprintf("%d ms", r.Latency)
	return r
}

// lookup asks one DNS server directly.
func lookup(ctx context.Context, server, name string) ([]string, time.Duration, error) {
	c, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
	}}
	t := time.Now()
	a, err := res.LookupHost(c, name)
	return a, time.Since(t), err
}
