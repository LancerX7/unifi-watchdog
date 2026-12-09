package main

// UniFi lookups across many sites on one console (e.g. a Cloud Key Gen2 hosting 10+
// offices). A tripwire hit is traced to a MAC address, which is then blocked at EVERY
// site, so the device can't simply turn up at another office.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type siteRef struct {
	ID   string `json:"name"` // UniFi's internal site name, e.g. "default" or "x7k2m9qa"
	Desc string `json:"desc"` // what people call it, e.g. "Head Office"
}

func (s siteRef) label() string {
	if s.Desc != "" {
		return s.Desc
	}
	return s.ID
}

// ---- site list (cached) ----

var siteCache struct {
	sync.Mutex
	at    map[string]time.Time
	sites map[string][]siteRef
}

// allSites asks the console for every site the API key can see (cached 10 min).
func allSites(ctx context.Context, u *UnifiCfg) ([]siteRef, error) {
	key := u.URL
	siteCache.Lock()
	if siteCache.at == nil {
		siteCache.at, siteCache.sites = map[string]time.Time{}, map[string][]siteRef{}
	}
	if time.Since(siteCache.at[key]) < 10*time.Minute && len(siteCache.sites[key]) > 0 {
		s := siteCache.sites[key]
		siteCache.Unlock()
		return s, nil
	}
	siteCache.Unlock()
	var r struct {
		Data []siteRef `json:"data"`
	}
	if _, err := getJSON(ctx, u.base()+"/api/self/sites", map[string]string{"X-API-KEY": u.APIKey, "Accept": "application/json"}, &r); err != nil {
		return nil, err
	}
	sort.Slice(r.Data, func(i, j int) bool { return r.Data[i].label() < r.Data[j].label() })
	siteCache.Lock()
	siteCache.at[key], siteCache.sites[key] = time.Now(), r.Data
	siteCache.Unlock()
	return r.Data, nil
}

// sitesFor is the set of sites WatchDog watches on this console: all of them, or the
// ones ticked in Setup.
func sitesFor(ctx context.Context, u *UnifiCfg) ([]siteRef, error) {
	all, err := allSites(ctx, u)
	if err != nil {
		// console unreachable: fall back to the configured IDs so a block can still be tried
		var out []siteRef
		for _, id := range u.Sites {
			out = append(out, siteRef{ID: id})
		}
		if len(out) == 0 && u.Site != "" {
			out = []siteRef{{ID: u.Site}}
		}
		return out, err
	}
	if u.AllSites || (len(u.Sites) == 0 && u.Site == "") {
		return all, nil
	}
	want := map[string]bool{}
	for _, id := range u.Sites {
		want[id] = true
	}
	if u.Site != "" {
		want[u.Site] = true
	}
	var out []siteRef
	for _, s := range all {
		if want[s.ID] {
			out = append(out, s)
		}
	}
	return out, nil
}

// ---- finding a device ----

type clientHit struct {
	Name string
	MAC  string
	Site siteRef
	U    *UnifiCfg
}

// findClients searches every watched site (in parallel) for clients with this IP and/or MAC.
func findClients(cfg *Config, ip, mac string) []clientHit {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var (
		mu  sync.Mutex
		out []clientHit
		wg  sync.WaitGroup
	)
	for ui := range cfg.Unifi {
		u := &cfg.Unifi[ui]
		sites, _ := sitesFor(ctx, u)
		for _, s := range sites {
			wg.Add(1)
			go func(u *UnifiCfg, s siteRef) {
				defer wg.Done()
				var sta struct {
					Data []struct {
						IP       string `json:"ip"`
						MAC      string `json:"mac"`
						Name     string `json:"name"`
						Hostname string `json:"hostname"`
						OUI      string `json:"oui"`
					} `json:"data"`
				}
				if _, err := getJSON(ctx, u.base()+"/api/s/"+s.ID+"/stat/sta", map[string]string{"X-API-KEY": u.APIKey}, &sta); err != nil {
					return
				}
				for _, c := range sta.Data {
					if !(c.IP == ip || (mac != "" && strings.EqualFold(c.MAC, mac))) {
						continue
					}
					n := c.Name
					if n == "" {
						n = c.Hostname
					}
					if n == "" && c.OUI != "" {
						n = "unnamed " + c.OUI + " device"
					}
					if n == "" {
						n = "unnamed device"
					}
					mu.Lock()
					out = append(out, clientHit{Name: n, MAC: strings.ToLower(c.MAC), Site: s, U: u})
					mu.Unlock()
				}
			}(u, s)
		}
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Site.label() < out[j].Site.label() })
	return out
}

// arpMAC returns the MAC of an IP on the box's own network segment ("" if the IP is
// routed from elsewhere, or unknown). It is read from the kernel's neighbour table, so
// it's right even if UniFi hasn't seen the device.
func arpMAC(ip string) string {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		// IP address, HW type, Flags, HW address, Mask, Device
		if len(f) >= 4 && f[0] == ip && f[2] != "0x0" && f[3] != "00:00:00:00:00:00" {
			return strings.ToLower(f[3])
		}
	}
	return ""
}

// locate works out who an IP is. It returns the chosen match (nil if none or unsure),
// the MAC to act on ("" if unknown), and every candidate seen.
func locate(cfg *Config, ip string) (best *clientHit, mac string, cands []clientHit) {
	mac = arpMAC(ip)
	cands = findClients(cfg, ip, mac)
	if mac != "" {
		// Same segment: the MAC is certain. Prefer the UniFi record with that MAC.
		for i := range cands {
			if cands[i].MAC == mac {
				return &cands[i], mac, cands
			}
		}
		return nil, mac, cands
	}
	// Routed from another subnet: trust the IP only if exactly one MAC has it.
	macs := map[string]bool{}
	for _, c := range cands {
		if c.Name != "" {
			macs[c.MAC] = true
		}
	}
	if len(macs) == 1 {
		return &cands[0], cands[0].MAC, cands
	}
	return nil, "", cands
}

// lookupClient names an IP for alerts and logs: "Name (Site)" and its MAC.
func lookupClient(cfg *Config, ip string) (string, string) {
	best, mac, cands := locate(cfg, ip)
	switch {
	case best != nil:
		return best.Name + " (" + best.Site.label() + ")", best.MAC
	case mac != "":
		return "Unknown device " + ip, mac
	case len(cands) > 1:
		return fmt.Sprintf("%s (ambiguous: %d sites have this IP)", ip, len(cands)), ""
	}
	return "Unknown device " + ip, ""
}

// ---- blocking ----

// unifiStamgr sends a client command (block-sta / unblock-sta) to one site.
func unifiStamgr(u *UnifiCfg, site, cmd, mac string) error {
	body, _ := json.Marshal(map[string]string{"cmd": cmd, "mac": strings.ToLower(mac)})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.base()+"/api/s/"+site+"/cmd/stamgr", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-API-KEY", u.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var r struct {
		Meta struct {
			RC  string `json:"rc"`
			Msg string `json:"msg"`
		} `json:"meta"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r)
	if resp.StatusCode != 200 || r.Meta.RC != "ok" {
		return fmt.Errorf("HTTP %d %s %s", resp.StatusCode, r.Meta.RC, r.Meta.Msg)
	}
	return nil
}

type siteResult struct {
	Site siteRef
	U    *UnifiCfg
	Err  error
}

// stamgrEverywhere runs a block/unblock for one MAC at every watched site in parallel.
func stamgrEverywhere(cfg *Config, cmd, mac string) []siteResult {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var (
		mu  sync.Mutex
		out []siteResult
		wg  sync.WaitGroup
	)
	for ui := range cfg.Unifi {
		u := &cfg.Unifi[ui]
		sites, _ := sitesFor(ctx, u)
		for _, s := range sites {
			wg.Add(1)
			go func(u *UnifiCfg, s siteRef) {
				defer wg.Done()
				err := unifiStamgr(u, s.ID, cmd, mac)
				mu.Lock()
				out = append(out, siteResult{Site: s, U: u, Err: err})
				mu.Unlock()
			}(u, s)
		}
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Site.label() < out[j].Site.label() })
	return out
}

// isOnLink says whether an IP is on the box's own subnet (WAN port).
func isOnLink(ip string) bool {
	p := net.ParseIP(ip)
	ifc, err := net.InterfaceByName(wanIf())
	if err != nil || p == nil {
		return false
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.Contains(p) {
			return true
		}
	}
	return false
}
