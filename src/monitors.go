package main

// "Things to watch": simple up/down checks added on the Setup page, e.g. a server's
// web page, a NAS share or a Pi-hole. Shown as their own card on the dashboard and
// alerted like everything else.
//
//   tcp   host:port answers                     e.g. 192.168.1.10:445
//   http  URL answers with a status below 400   e.g. https://192.168.1.20/
//   dns   a DNS server answers a lookup         e.g. 192.168.1.8 (looks up "example.com"),
//                                                or 192.168.1.8 nas.home (must resolve)

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Monitor struct {
	Name   string `json:"name"`
	Type   string `json:"type"`   // tcp | http | dns
	Target string `json:"target"` // see above
}

func (m Monitor) id() string { return "mon:" + m.Type + ":" + m.Target }

func validateMonitor(m Monitor) (Monitor, error) {
	m.Name, m.Target, m.Type = strings.TrimSpace(m.Name), strings.TrimSpace(m.Target), strings.ToLower(strings.TrimSpace(m.Type))
	if m.Name == "" {
		m.Name = m.Target
	}
	if len(m.Name) > 40 {
		m.Name = m.Name[:40]
	}
	switch m.Type {
	case "tcp":
		host, port, err := net.SplitHostPort(m.Target)
		if p, _ := strconv.Atoi(port); err != nil || host == "" || p < 1 || p > 65535 {
			return m, fmt.Errorf("%q: TCP checks need host:port, e.g. 192.168.1.10:445", m.Name)
		}
	case "http":
		if !strings.HasPrefix(m.Target, "http://") && !strings.HasPrefix(m.Target, "https://") {
			m.Target = "http://" + m.Target
		}
		if u, err := url.Parse(m.Target); err != nil || u.Host == "" {
			return m, fmt.Errorf("%q: web checks need a URL, e.g. https://192.168.1.20/", m.Name)
		}
	case "dns":
		f := strings.Fields(m.Target)
		if len(f) == 0 || len(f) > 2 || net.ParseIP(f[0]) == nil {
			return m, fmt.Errorf("%q: DNS checks need the server's IP, optionally followed by a name to look up", m.Name)
		}
	default:
		return m, fmt.Errorf("%q: type must be tcp, http or dns", m.Name)
	}
	return m, nil
}

func checkMonitor(ctx context.Context, m Monitor) Result {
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
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "udp", net.JoinHostPort(f[0], "53"))
		}}
		var ips []string
		ips, err = res.LookupHost(ctx, name)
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
