// WatchDog: a honeypot tripwire for UniFi networks, made from an old UniFi Cloud Key Gen1
// or UniFi Security Gateway (USG 3P). https://github.com/LancerX7/unifi-watchdog
//
// It is NOT a router. It sits on the network as one ordinary host, opens decoy services
// that nothing legitimate should ever touch, and when something does: an alert (Teams,
// Discord and/or Telegram), the LED flashes and (optionally) the device is blocked in the
// UniFi console straight away, at every site.
//
// Everything is configured from the web page (Setup), which is password protected.
//
// LED: solid white = all good, flashing white = needs checking. Blue is never used.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	embedpkg "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
)

//go:embed web
var webFS embedpkg.FS

// ---------- config ----------

type UnifiCfg struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	APIKey     string `json:"api_key"`
	Site       string   `json:"site,omitempty"` // old single-site setting (still honoured)
	AllSites   bool     `json:"all_sites"`      // watch + block at every site the key can see
	Sites      []string `json:"sites"`          // otherwise: these site IDs
	SelfHosted bool     `json:"self_hosted"`    // Network app on a PC/server: no /proxy/network prefix
}

// base is the Network API root, e.g. https://10.0.0.1/proxy/network
func (u *UnifiCfg) base() string {
	b := strings.TrimRight(u.URL, "/")
	if !u.SelfHosted {
		b += "/proxy/network"
	}
	return b
}

type TelegramCfg struct {
	Token  string `json:"token"`   // from @BotFather, e.g. 123456:ABC-DEF…
	ChatID string `json:"chat_id"` // a user, group (-100…) or channel (@name)
}

// alertsSet: at least one alert destination is configured.
func (c *Config) alertsSet() bool {
	return c.TeamsWebhook != "" || c.DiscordWebhook != "" || (c.Telegram.Token != "" && c.Telegram.ChatID != "")
}

// alertHost is where alerts go, used to test the internet and DNS.
func (c *Config) alertHost() string {
	for _, u := range []string{c.TeamsWebhook, c.DiscordWebhook} {
		if h := webhookHost(u); h != "" {
			return h
		}
	}
	if c.Telegram.Token != "" {
		return "api.telegram.org:443"
	}
	return "www.cloudflare.com:443"
}

func (c *Config) newNotifier() *Notifier {
	return newNotifier(c.TeamsWebhook, c.DiscordWebhook, c.Telegram, c.Name, func() string { return pageURL(c) })
}

type AuthCfg struct {
	Salt   string `json:"salt"`
	Hash   string `json:"hash"`
	Iter   int    `json:"iter"`
	Secret string `json:"secret"` // signs login cookies; rotated on password change
}

type NetCfg struct {
	Mode    string   `json:"mode"` // dhcp | static
	IP      string   `json:"ip"`
	Netmask string   `json:"netmask"`
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dns"`
}

type Config struct {
	Name            string      `json:"name"`
	Hostname        string      `json:"hostname"`
	Timezone        string      `json:"timezone"`
	Listen          string      `json:"listen"`
	IntervalSeconds int         `json:"interval_seconds"`
	LED             bool        `json:"led"`
	Unifi           []UnifiCfg  `json:"unifi"`
	TeamsWebhook    string      `json:"teams_webhook"`
	DiscordWebhook  string      `json:"discord_webhook"`
	Telegram        TelegramCfg `json:"telegram"`
	Monitors        []Monitor   `json:"monitors"` // "Things to watch" added in Setup
	Tripwire        TripwireCfg `json:"tripwire"`
	AlertAfter      int         `json:"alert_after_failures"`
	Auth            AuthCfg     `json:"auth"`
	Network         NetCfg      `json:"network"`
	SSHKeys         []SSHKey    `json:"ssh_keys"` // PCs allowed to SSH in, added in Setup
}

var defaultPorts = map[string]string{"21": "FTP", "23": "Telnet", "445": "SMB", "2222": "SSH", "3389": "RDP", "5900": "VNC", "8443": "Web"}

func copyPorts(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func defaultConfig() Config {
	return Config{
		Name: "WatchDog", Hostname: "watchdog", Timezone: detectTimezone(), Listen: ":80",
		IntervalSeconds: 30, LED: true, AlertAfter: 2,
		Tripwire: TripwireCfg{Enabled: true, Ports: copyPorts(defaultPorts), FlashMinutes: 60, CooldownMinutes: 10},
		Network:  NetCfg{Mode: "dhcp"},
	}
}

var (
	cfgPath string
	cfgMu   sync.Mutex // guards writes of the config file (and cfg.Auth)
)

func loadConfig(path string) (Config, error) {
	c := defaultConfig()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	// Unmarshalling into a map merges keys, so start with no decoys: otherwise a default
	// decoy removed in Setup would come back on every restart.
	c.Tripwire.Ports = nil
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.Listen == "" {
		c.Listen = ":80"
	}
	if c.IntervalSeconds < 10 {
		c.IntervalSeconds = 30
	}
	if c.AlertAfter < 1 {
		c.AlertAfter = 2
	}
	if c.Name == "" {
		c.Name = "WatchDog"
	}
	if c.Tripwire.Ports == nil {
		c.Tripwire.Ports = copyPorts(defaultPorts)
	}
	return c, nil
}

func saveConfig(c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := cfgPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, cfgPath)
}

// ---------- results + store (same model as the home WatchDog) ----------

type Result struct {
	ID       string    `json:"id"`
	Group    string    `json:"group"`
	Name     string    `json:"name"`
	OK       bool      `json:"ok"`
	Critical bool      `json:"critical"`
	Detail   string    `json:"detail"`
	Value    string    `json:"value,omitempty"`
	Link     string    `json:"link,omitempty"`
	Latency  int64     `json:"latency_ms"`
	Muted    bool      `json:"muted"`
	Since    time.Time `json:"since"`
	History  []int8    `json:"history"`
}

const historyLen = 60

type checkState struct {
	ok       bool
	since    time.Time
	history  []int8
	fails    int
	alerted  bool
	lastSeen time.Time
}

type UpEvent struct {
	R    Result
	Down time.Duration
}

type Store struct {
	mu         sync.Mutex
	results    []Result
	states     map[string]*checkState
	muted      map[string]bool
	lastRun    time.Time
	lastDur    time.Duration
	started    time.Time
	ledFlash   bool
	stateFile  string
	maintUntil time.Time
	maintBy    string
}

func (s *Store) maintLocked() bool { return time.Now().Before(s.maintUntil) }

func newStore(stateFile string) *Store {
	s := &Store{states: map[string]*checkState{}, muted: map[string]bool{}, started: time.Now(), ledFlash: true, stateFile: stateFile}
	if b, err := os.ReadFile(stateFile); err == nil {
		var st struct {
			Muted      []string  `json:"muted"`
			MaintUntil time.Time `json:"maint_until"`
			MaintBy    string    `json:"maint_by"`
		}
		if json.Unmarshal(b, &st) == nil {
			for _, id := range st.Muted {
				s.muted[id] = true
			}
			s.maintUntil, s.maintBy = st.MaintUntil, st.MaintBy
		}
	}
	return s
}

func (s *Store) saveLocked() {
	ids := make([]string, 0, len(s.muted))
	for id := range s.muted {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	st := map[string]any{"muted": ids}
	if s.maintLocked() {
		st["maint_until"], st["maint_by"] = s.maintUntil, s.maintBy
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	tmp := s.stateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, s.stateFile)
	}
}

func (s *Store) update(rs []Result, dur time.Duration, alertAfter int) (downs []Result, ups []UpEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	maint := s.maintLocked()
	seen := map[string]bool{}
	alert := false
	for i := range rs {
		r := &rs[i]
		seen[r.ID] = true
		st := s.states[r.ID]
		if st == nil {
			st = &checkState{ok: r.OK, since: now}
			s.states[r.ID] = st
		}
		prevSince := st.since
		if st.ok != r.OK {
			log.Printf("state change: %s / %s -> ok=%v (%s)", r.Group, r.Name, r.OK, r.Detail)
			st.ok, st.since = r.OK, now
		}
		if r.OK {
			st.fails = 0
		} else {
			st.fails++
		}
		muted := s.muted[r.ID] || maint
		if st.alerted && (r.OK || muted || !r.Critical) {
			if r.OK {
				ups = append(ups, UpEvent{R: *r, Down: now.Sub(prevSince)})
			}
			st.alerted = false
		}
		if !r.OK && r.Critical && !muted && !st.alerted && st.fails >= alertAfter {
			st.alerted = true
			d := *r
			d.Since = st.since
			downs = append(downs, d)
		}
		v := int8(0)
		if r.OK {
			v = 1
		}
		st.history = append(st.history, v)
		if len(st.history) > historyLen {
			st.history = st.history[len(st.history)-historyLen:]
		}
		r.Since = st.since
		r.History = append([]int8(nil), st.history...)
		r.Muted = s.muted[r.ID]
		if r.Critical && !r.OK && !r.Muted && !maint {
			alert = true
		}
	}
	for id, st := range s.states {
		if seen[id] {
			st.lastSeen = now
		} else if now.Sub(st.lastSeen) > time.Hour {
			delete(s.states, id)
		}
	}
	s.results, s.lastRun, s.lastDur, s.ledFlash = rs, now, dur, alert
	return downs, ups
}

func (s *Store) setMaint(d time.Duration, by string) (wasOn bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	wasOn = s.maintLocked()
	if d > 0 {
		s.maintUntil, s.maintBy = time.Now().Add(d), by
	} else {
		s.maintUntil, s.maintBy = time.Time{}, ""
	}
	s.saveLocked()
	return wasOn
}

func (s *Store) setMuted(id string, m bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m {
		s.muted[id] = true
	} else {
		delete(s.muted, id)
	}
	for i := range s.results {
		if s.results[i].ID == id {
			s.results[i].Muted = m
		}
	}
	s.saveLocked()
}

// ---------- HTTP helpers ----------

var insecureTLS = &tls.Config{InsecureSkipVerify: true} // UniFi consoles use self-signed certs

var httpc = &http.Client{
	Timeout: 8 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:     insecureTLS,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     60 * time.Second,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	},
}

func getJSON(ctx context.Context, url string, hdr map[string]string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return 200, json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timed out"
	}
	m := err.Error()
	switch {
	case strings.Contains(m, "connection refused"):
		return "connection refused"
	case strings.Contains(m, "no route to host"), strings.Contains(m, "host is unreachable"):
		return "unreachable"
	case strings.Contains(m, "deadline exceeded"), strings.Contains(m, "Timeout"):
		return "timed out"
	case strings.Contains(m, "HTTP 401"):
		return "API key rejected (HTTP 401)"
	case strings.Contains(m, "HTTP 403"):
		return "API key not allowed (HTTP 403)"
	}
	if i := strings.LastIndex(m, ": "); i >= 0 && len(m)-i < 60 {
		return m[i+2:]
	}
	return m
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// ---------- this box's network ----------

type NetInfo struct {
	IP      string `json:"ip"`
	CIDR    string `json:"cidr"`
	MAC     string `json:"mac"`
	Gateway string `json:"gateway"`
	Link    bool   `json:"link"`
	Speed   string `json:"speed"`
}

func netInfo() NetInfo {
	ni := NetInfo{}
	wanIf := wanIf()
	if ifc, err := net.InterfaceByName(wanIf); err == nil {
		ni.MAC = ifc.HardwareAddr.String()
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
					ni.IP, ni.CIDR = ipn.IP.String(), ipn.String()
					break
				}
			}
		}
	}
	ni.Link = readSys("/sys/class/net/"+wanIf+"/carrier") == "1"
	if s := readSys("/sys/class/net/" + wanIf + "/speed"); s != "" && s != "-1" {
		ni.Speed = s + " Mbps"
	}
	ni.Gateway = defaultGateway(wanIf)
	return ni
}

func pageURL(cfg *Config) string {
	ip := netInfo().IP
	if ip == "" {
		return ""
	}
	port := strings.TrimPrefix(cfg.Listen, ":")
	if port == "80" || port == "" {
		return "http://" + ip + "/"
	}
	return "http://" + ip + ":" + port + "/"
}

// ---------- checks ----------

func runChecks(cfg *Config, n *Notifier) []Result {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out []Result
	g := "This box"
	ni := netInfo()
	wan := Result{ID: "box:wan", Group: g, Name: map[bool]string{true: "Network (WAN port)", false: "Network"}[isOpenWrt()], Critical: true}
	switch {
	case !ni.Link:
		wan.Detail = "no cable / no link"
	case ni.IP == "":
		wan.Detail = "link up but no IP address (DHCP?)"
	default:
		wan.OK = true
		wan.Value = ni.IP
		wan.Detail = "gateway " + orDash(ni.Gateway) + " · " + ni.MAC
		if ni.Speed != "" {
			wan.Detail += " · " + ni.Speed
		}
	}
	out = append(out, wan)

	inet := Result{ID: "box:internet", Group: g, Name: "Internet", Critical: true}
	t := time.Now()
	d := net.Dialer{Timeout: 4 * time.Second}
	target := cfg.alertHost()
	tname := strings.TrimSuffix(target, ":443")
	if c, err := d.DialContext(ctx, "tcp", target); err != nil {
		inet.Detail = "can't reach " + tname + " — " + shortErr(err) + " (alerts queue until it's back)"
	} else {
		c.Close()
		inet.OK = true
		inet.Latency = time.Since(t).Milliseconds()
		inet.Value = fmt.Sprintf("%d ms", inet.Latency)
		inet.Detail = tname + " reachable"
	}
	out = append(out, inet)

	dc := Result{ID: "box:alerts", Group: g, Name: "Alerts", Critical: true}
	if n == nil {
		dc.Critical = false
		dc.Detail = "not set up yet: add Teams, Discord or Telegram in Setup"
	} else {
		var names, waiting []string
		for _, t := range n.targets {
			names = append(names, map[string]string{"teams": "Teams", "discord": "Discord", "telegram": "Telegram"}[t.kind])
		}
		for k, p := range n.pending() {
			if p > 0 {
				waiting = append(waiting, fmt.Sprintf("%d for %s", p, k))
			}
		}
		sort.Strings(waiting)
		if len(waiting) > 0 {
			dc.Detail = "waiting to send: " + strings.Join(waiting, ", ")
			dc.Value = "queued"
		} else {
			dc.OK = true
			dc.Value = strings.Join(names, " + ")
			dc.Detail = "nothing waiting"
		}
	}
	out = append(out, dc)

	if len(cfg.Monitors) > 0 {
		res := make([][]Result, len(cfg.Monitors))
		var wg sync.WaitGroup
		for i, m := range cfg.Monitors {
			wg.Add(1)
			go func() { defer wg.Done(); res[i] = checkMonitor(ctx, m) }()
		}
		wg.Wait()
		for _, rs := range res {
			out = append(out, rs...)
		}
	}

	if len(cfg.Unifi) == 0 {
		out = append(out, Result{ID: "unifi:none", Group: "UniFi", Name: "Console", Detail: "not set up yet: add the console URL and API key in Setup (needed to name and quarantine devices)"})
	}
	for _, u := range cfg.Unifi {
		out = append(out, checkUnifi(ctx, u)...)
	}
	return out
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func checkUnifi(ctx context.Context, u UnifiCfg) []Result {
	g := "UniFi · " + u.Name
	id := "unifi:" + u.URL
	hdr := map[string]string{"X-API-KEY": u.APIKey, "Accept": "application/json"}
	con := Result{ID: id + ":console", Group: g, Name: "Console", Critical: true, Link: u.URL}
	t := time.Now()
	sites, err := sitesFor(ctx, &u)
	con.Latency = time.Since(t).Milliseconds()
	if err != nil || len(sites) == 0 {
		if err == nil {
			err = errors.New("none of the chosen sites exist any more")
		}
		con.Detail = "can't reach " + u.URL + " — " + shortErr(err) + ". Quarantine can't work until this is fixed."
		return []Result{con}
	}
	var sys struct {
		Data []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"data"`
	}
	con.OK = true
	con.Value = fmt.Sprintf("%d ms", con.Latency)
	con.Detail = u.URL
	if _, err := getJSON(ctx, u.base()+"/api/s/"+sites[0].ID+"/stat/sysinfo", hdr, &sys); err == nil && len(sys.Data) > 0 {
		con.Detail = fmt.Sprintf("%s · Network %s", sys.Data[0].Name, sys.Data[0].Version)
	}

	// client lists at every watched site, in parallel
	type res struct {
		s   siteRef
		n   int
		err error
	}
	ch := make(chan res, len(sites))
	for _, s := range sites {
		go func(s siteRef) {
			var sta struct {
				Data []json.RawMessage `json:"data"`
			}
			_, err := getJSON(ctx, u.base()+"/api/s/"+s.ID+"/stat/sta", hdr, &sta)
			ch <- res{s, len(sta.Data), err}
		}(s)
	}
	total, bad := 0, []string{}
	for range sites {
		r := <-ch
		if r.err != nil {
			bad = append(bad, r.s.label()+" ("+shortErr(r.err)+")")
		}
		total += r.n
	}
	sort.Strings(bad)
	scope := "all sites"
	if !u.AllSites {
		scope = "chosen sites"
	}
	cl := Result{ID: id + ":sites", Group: g, Name: "Sites watched", Critical: true,
		Value: fmt.Sprintf("%d sites", len(sites)), OK: len(bad) == 0}
	cl.Detail = fmt.Sprintf("%s · %d devices online that WatchDog can name and block", scope, total)
	if len(bad) > 0 {
		cl.Detail = fmt.Sprintf("can't read %d of %d sites: %s", len(bad), len(sites), clip(strings.Join(bad, ", "), 300))
	}
	return []Result{con, cl}
}

// unifiSites tries both console types and returns the sites the key can see.
func unifiProbe(ctx context.Context, u UnifiCfg) (UnifiCfg, []map[string]string, string, error) {
	hdr := map[string]string{"X-API-KEY": u.APIKey, "Accept": "application/json"}
	var sites struct {
		Data []struct {
			Name string `json:"name"`
			Desc string `json:"desc"`
		} `json:"data"`
	}
	var firstErr error
	for _, self := range []bool{false, true} {
		u.SelfHosted = self
		code, err := getJSON(ctx, u.base()+"/api/self/sites", hdr, &sites)
		if err == nil && len(sites.Data) > 0 {
			out := []map[string]string{}
			for _, s := range sites.Data {
				out = append(out, map[string]string{"name": s.Name, "desc": s.Desc})
			}
			ver := ""
			site := sites.Data[0].Name
			var sys struct {
				Data []struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"data"`
			}
			if _, err := getJSON(ctx, u.base()+"/api/s/"+site+"/stat/sysinfo", hdr, &sys); err == nil && len(sys.Data) > 0 {
				ver = sys.Data[0].Name + " · Network " + sys.Data[0].Version
			}
			return u, out, ver, nil
		}
		if firstErr == nil || code == 401 || code == 403 {
			if err == nil {
				err = errors.New("no sites visible to this key")
			}
			firstErr = err
		}
	}
	return u, nil, "", firstErr
}

// ---------- LED ----------

const ledDir = "/sys/class/leds"

var ledWhite, ledBlue string

func findLEDs() {
	ents, _ := os.ReadDir(ledDir)
	for _, e := range ents {
		n := e.Name()
		switch {
		case strings.Contains(n, "white") && ledWhite == "":
			ledWhite = n
		case strings.Contains(n, "blue") && ledBlue == "":
			ledBlue = n
		}
	}
}

func writeSys(path, val string) error { return os.WriteFile(path, []byte(val), 0o644) }

func readSys(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

func currentTrigger(led string) string {
	t := readSys(filepath.Join(ledDir, led, "trigger"))
	if i := strings.Index(t, "["); i >= 0 {
		if j := strings.Index(t[i:], "]"); j > 0 {
			return t[i+1 : i+j]
		}
	}
	return ""
}

func setLED(flash bool) {
	if ledBlue != "" {
		if currentTrigger(ledBlue) != "none" {
			_ = writeSys(filepath.Join(ledDir, ledBlue, "trigger"), "none")
		}
		if readSys(filepath.Join(ledDir, ledBlue, "brightness")) != "0" {
			_ = writeSys(filepath.Join(ledDir, ledBlue, "brightness"), "0")
		}
	}
	if ledWhite == "" {
		return
	}
	w := filepath.Join(ledDir, ledWhite)
	if flash {
		if currentTrigger(ledWhite) != "timer" {
			_ = writeSys(filepath.Join(w, "trigger"), "timer")
			_ = writeSys(filepath.Join(w, "delay_on"), "400")
			_ = writeSys(filepath.Join(w, "delay_off"), "400")
		}
		return
	}
	if currentTrigger(ledWhite) != "none" {
		_ = writeSys(filepath.Join(w, "trigger"), "none")
	}
	if readSys(filepath.Join(w, "brightness")) == "0" {
		_ = writeSys(filepath.Join(w, "brightness"), "255")
	}
}

// ---------- auth ----------

const cookieName = "wd_session"
const sessionLife = 12 * time.Hour

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashPassword(pw, salt string, iter int) string {
	k, _ := pbkdf2.Key(sha256.New, pw, []byte(salt), iter, 32)
	return hex.EncodeToString(k)
}

func checkPassword(a AuthCfg, pw string) bool {
	if a.Hash == "" {
		return false
	}
	got := hashPassword(pw, a.Salt, a.Iter)
	return subtle.ConstantTimeCompare([]byte(got), []byte(a.Hash)) == 1
}

func sign(secret, msg string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

func issueCookie(w http.ResponseWriter, secret string) {
	exp := strconv.FormatInt(time.Now().Add(sessionLife).Unix(), 10)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: exp + "." + sign(secret, exp), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionLife.Seconds())})
}

func validCookie(r *http.Request, secret string) bool {
	c, err := r.Cookie(cookieName)
	if err != nil || secret == "" {
		return false
	}
	exp, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(sign(secret, exp))) {
		return false
	}
	t, err := strconv.ParseInt(exp, 10, 64)
	return err == nil && time.Now().Unix() < t
}

// login throttling: 5 wrong passwords from one IP in 10 min locks that IP out for 10 min.
type throttle struct {
	mu      sync.Mutex
	fails   map[string][]time.Time
	alerted map[string]time.Time
}

func (t *throttle) recent(ip string) []time.Time {
	var keep []time.Time
	for _, x := range t.fails[ip] {
		if time.Since(x) < 10*time.Minute {
			keep = append(keep, x)
		}
	}
	t.fails[ip] = keep
	return keep
}

// ---------- system (OpenWrt uci) ----------

func haveUCI() bool { _, err := exec.LookPath("uci"); return err == nil }

func uci(args ...string) error {
	out, err := exec.Command("uci", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("uci %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

var hostRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var (
	macRe          = regexp.MustCompile(`^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$`)
	discordRe      = regexp.MustCompile(`^https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+$`)
	telegramTokRe  = regexp.MustCompile(`^\d{5,12}:[\w-]{30,50}$`)
	telegramChatRe = regexp.MustCompile(`^(-?\d{3,20}|@\w{5,32})$`)
)

// applySystem writes hostname, timezone and WAN settings to OpenWrt. Returns whether the
// network needs a reload.
func applySystem(old, nw *Config) (bool, error) {
	if os.Geteuid() != 0 {
		return false, nil // test runs on a PC: don't touch the system
	}
	if ob, nb := fmt.Sprint(old.SSHKeys), fmt.Sprint(nw.SSHKeys); ob != nb {
		if err := writeSSHKeys(nw.SSHKeys); err != nil {
			return false, err
		}
	}
	if !isOpenWrt() {
		// Cloud Key / Debian: hostname + timezone only. The network stays as the OS has it
		// (DHCP by default); set a DHCP reservation in UniFi for a fixed address.
		if old.Hostname != nw.Hostname {
			if err := setHostnameDebian(nw.Hostname); err != nil {
				return false, err
			}
		}
		if old.Timezone != nw.Timezone {
			_ = os.WriteFile("/etc/timezone", []byte(nw.Timezone+"\n"), 0o644)
			_ = os.Remove("/etc/localtime")
			_ = os.Symlink("/usr/share/zoneinfo/"+nw.Timezone, "/etc/localtime")
		}
		return false, nil
	}
	if old.Hostname != nw.Hostname || old.Timezone != nw.Timezone {
		if err := uci("set", "system.@system[0].hostname="+nw.Hostname); err != nil {
			return false, err
		}
		_ = uci("set", "system.@system[0].zonename="+nw.Timezone)
		_ = uci("set", "network.wan.hostname="+nw.Hostname)
		_ = uci("commit", "system")
		_ = os.WriteFile("/proc/sys/kernel/hostname", []byte(nw.Hostname), 0o644)
	}
	o, n := old.Network, nw.Network
	if o.Mode == n.Mode && o.IP == n.IP && o.Netmask == n.Netmask && o.Gateway == n.Gateway &&
		strings.Join(o.DNS, ",") == strings.Join(n.DNS, ",") && old.Hostname == nw.Hostname {
		return false, nil
	}
	for _, k := range []string{"ipaddr", "netmask", "gateway", "dns"} {
		_ = uci("-q", "delete", "network.wan."+k)
	}
	if n.Mode == "static" {
		_ = uci("set", "network.wan.proto=static")
		_ = uci("set", "network.wan.ipaddr="+n.IP)
		_ = uci("set", "network.wan.netmask="+n.Netmask)
		if n.Gateway != "" {
			_ = uci("set", "network.wan.gateway="+n.Gateway)
		}
		for _, d := range n.DNS {
			_ = uci("add_list", "network.wan.dns="+d)
		}
	} else {
		_ = uci("set", "network.wan.proto=dhcp")
	}
	_ = uci("set", "network.wan.hostname="+nw.Hostname)
	return true, uci("commit", "network")
}

// ---------- settings API ----------

type settingsView struct {
	Name     string          `json:"name"`
	Hostname string          `json:"hostname"`
	Timezone string          `json:"timezone"`
	Port     int             `json:"port"`
	Teams    map[string]any  `json:"teams"`
	Discord  map[string]any  `json:"discord"`
	Telegram map[string]any  `json:"telegram"`
	Monitors []map[string]any `json:"monitors"`
	Platform map[string]any  `json:"platform"`
	Unifi    map[string]any  `json:"unifi"`
	Tripwire map[string]any  `json:"tripwire"`
	Network  NetCfg          `json:"network"`
	SSHKeys  []map[string]string `json:"ssh_keys"`
	Current  NetInfo         `json:"current"`
	Extra    map[string]bool `json:"extra"`
}

func hint(secret string) string {
	if secret == "" {
		return ""
	}
	if len(secret) <= 8 {
		return "saved"
	}
	return "saved · ends in " + secret[len(secret)-4:]
}

func listenPort(l string) int {
	p, _ := strconv.Atoi(strings.TrimPrefix(l, ":"))
	if p == 0 {
		p = 80
	}
	return p
}

func viewSettings(c *Config) settingsView {
	v := settingsView{Name: c.Name, Hostname: c.Hostname, Timezone: c.Timezone, Port: listenPort(c.Listen),
		Network: c.Network, SSHKeys: []map[string]string{}, Current: netInfo(), Extra: map[string]bool{"uci": haveUCI()}}
	for _, k := range c.SSHKeys {
		v.SSHKeys = append(v.SSHKeys, map[string]string{"name": k.Name, "key": k.Key, "fingerprint": sshFingerprint(k.Key)})
	}
	v.Teams = map[string]any{"set": c.TeamsWebhook != "", "hint": hint(c.TeamsWebhook)}
	v.Discord = map[string]any{"set": c.DiscordWebhook != "", "hint": hint(c.DiscordWebhook)}
	v.Telegram = map[string]any{"set": c.Telegram.Token != "", "hint": hint(c.Telegram.Token), "chat_id": c.Telegram.ChatID}
	// secrets never go to the browser: only whether one is saved
	v.Monitors = []map[string]any{}
	for _, m := range c.Monitors {
		v.Monitors = append(v.Monitors, map[string]any{"name": m.Name, "type": m.Type, "target": m.Target,
			"ignore": m.Ignore, "secret_set": m.Secret != "", "secret_hint": hint(m.Secret)})
	}
	v.Platform = map[string]any{"model": deviceModel(), "openwrt": isOpenWrt(), "version": version}
	if len(c.Unifi) > 0 {
		u := c.Unifi[0]
		chosen := append([]string{}, u.Sites...)
		if u.Site != "" {
			chosen = append(chosen, u.Site)
		}
		v.Unifi = map[string]any{"set": true, "name": u.Name, "url": u.URL, "all_sites": u.AllSites || len(chosen) == 0, "sites": chosen,
			"self_hosted": u.SelfHosted, "key_set": u.APIKey != "", "key_hint": hint(u.APIKey)}
	} else {
		v.Unifi = map[string]any{"set": false, "name": "UniFi", "url": "", "all_sites": true, "sites": []string{}}
	}
	t := c.Tripwire
	v.Tripwire = map[string]any{"ports": t.Ports, "quarantine": t.Quarantine, "exempt": nz(t.QuarantineExempt),
		"ignore": nz(t.Ignore), "flash_minutes": t.FlashMinutes, "cooldown_minutes": t.CooldownMinutes}
	return v
}

func nz(a []string) []string {
	if a == nil {
		return []string{}
	}
	return a
}

type settingsIn struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Timezone string `json:"timezone"`
	Port     int    `json:"port"`
	Teams    string `json:"teams_webhook"`   // "" keep, "-" remove
	Discord  string `json:"discord_webhook"` // "" keep, "-" remove
	Telegram struct {
		Token  string `json:"token"` // "" keep, "-" remove
		ChatID string `json:"chat_id"`
	} `json:"telegram"`
	Monitors []Monitor `json:"monitors"`
	Unifi    struct {
		Name       string `json:"name"`
		URL        string `json:"url"` // "" removes the console
		APIKey     string `json:"api_key"`
		AllSites   bool     `json:"all_sites"`
		Sites      []string `json:"sites"`
		SelfHosted bool     `json:"self_hosted"`
	} `json:"unifi"`
	Tripwire struct {
		Ports      map[string]string `json:"ports"`
		Quarantine bool              `json:"quarantine"`
		Exempt     []string          `json:"exempt"`
		Ignore     []string          `json:"ignore"`
		Flash      int               `json:"flash_minutes"`
		Cooldown   int               `json:"cooldown_minutes"`
	} `json:"tripwire"`
	Network NetCfg   `json:"network"`
	SSHKeys []SSHKey `json:"ssh_keys"`
}

func validIPv4(s string) bool { ip := net.ParseIP(s); return ip != nil && ip.To4() != nil }

func buildConfig(old Config, in settingsIn) (Config, error) {
	c := old
	c.Name = strings.TrimSpace(in.Name)
	if c.Name == "" || len(c.Name) > 40 {
		return c, errors.New("Name: 1-40 characters")
	}
	if !hostRe.MatchString(in.Hostname) {
		return c, errors.New("Hostname: letters, numbers and dashes only")
	}
	c.Hostname = in.Hostname
	if _, err := time.LoadLocation(in.Timezone); err != nil || in.Timezone == "" {
		return c, errors.New("Timezone not recognised (e.g. Europe/London, America/New_York, Australia/Sydney)")
	}
	c.Timezone = in.Timezone
	if in.Port < 1 || in.Port > 65535 {
		return c, errors.New("Page port must be 1-65535")
	}
	c.Listen = ":" + strconv.Itoa(in.Port)

	switch d := strings.TrimSpace(in.Teams); {
	case d == "-":
		c.TeamsWebhook = ""
	case d != "":
		if !strings.HasPrefix(d, "https://") || webhookHost(d) == "" {
			return c, errors.New("Teams webhook should be the https://… URL the Teams Workflow gives you")
		}
		c.TeamsWebhook = d
	}
	switch d := strings.TrimSpace(in.Discord); {
	case d == "-":
		c.DiscordWebhook = ""
	case d != "":
		if !discordRe.MatchString(d) {
			return c, errors.New("Discord webhook should look like https://discord.com/api/webhooks/123…/abc…")
		}
		c.DiscordWebhook = d
	}
	switch tok := strings.TrimSpace(in.Telegram.Token); {
	case tok == "-":
		c.Telegram = TelegramCfg{}
	default:
		if tok != "" {
			if !telegramTokRe.MatchString(tok) {
				return c, errors.New("Telegram bot token should look like 123456789:AAE… (from @BotFather)")
			}
			c.Telegram.Token = tok
		}
		chat := strings.TrimSpace(in.Telegram.ChatID)
		if chat != "" && !telegramChatRe.MatchString(chat) {
			return c, errors.New("Telegram chat ID should be a number (e.g. 123456789 or -1001234567890) or @channelname")
		}
		c.Telegram.ChatID = chat
		if c.Telegram.Token != "" && chat == "" {
			return c, errors.New("Telegram: add the chat ID too (or remove the bot)")
		}
		if c.Telegram.Token == "" && chat != "" {
			return c, errors.New("Telegram: paste the bot token too")
		}
	}

	c.Monitors = nil
	for _, m := range in.Monitors {
		if strings.TrimSpace(m.Target) == "" && strings.TrimSpace(m.Name) == "" {
			continue
		}
		remove := strings.TrimSpace(m.Secret) == "-"
		if remove {
			m.Secret = ""
		}
		vm, err := validateMonitor(m)
		if err != nil {
			return c, fmt.Errorf("Things to watch: %v", err)
		}
		// a blank secret box keeps the saved one (matched by type + address)
		if vm.Secret == "" && !remove {
			for _, om := range old.Monitors {
				if om.Type == vm.Type && om.Target == vm.Target {
					vm.Secret = om.Secret
				}
			}
		}
		if vm.needsSecret() && vm.Secret == "" {
			return c, fmt.Errorf("Things to watch: %q needs its %s", vm.Name, map[string]string{"proxmox": "API token", "unraid": "API key"}[vm.Type])
		}
		c.Monitors = append(c.Monitors, vm)
	}
	if len(c.Monitors) > 40 {
		return c, errors.New("Things to watch: 40 is the limit")
	}

	if u := strings.TrimSpace(in.Unifi.URL); u == "" {
		c.Unifi = nil
	} else {
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			u = "https://" + u
		}
		nu := UnifiCfg{Name: strings.TrimSpace(in.Unifi.Name), URL: strings.TrimRight(u, "/"), AllSites: in.Unifi.AllSites, SelfHosted: in.Unifi.SelfHosted}
		if nu.Name == "" {
			nu.Name = "UniFi"
		}
		if !nu.AllSites {
			for _, s := range in.Unifi.Sites {
				if s = strings.TrimSpace(s); s != "" {
					nu.Sites = append(nu.Sites, s)
				}
			}
			if len(nu.Sites) == 0 {
				return c, errors.New("UniFi: tick at least one site, or choose All sites")
			}
		}
		if k := strings.TrimSpace(in.Unifi.APIKey); k != "" {
			nu.APIKey = k
		} else if len(old.Unifi) > 0 {
			nu.APIKey = old.Unifi[0].APIKey
		}
		if nu.APIKey == "" {
			return c, errors.New("UniFi: paste an API key (or clear the URL to turn UniFi off)")
		}
		c.Unifi = []UnifiCfg{nu}
	}

	pagePort := strconv.Itoa(in.Port)
	ports := map[string]string{}
	for p, s := range in.Tripwire.Ports {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 1 || n > 65535 {
			return c, fmt.Errorf("Decoy port %q isn't a port number", p)
		}
		ps := strconv.Itoa(n)
		if ps == "22" || ps == pagePort || ps == "53" || ps == "67" {
			return c, fmt.Errorf("Decoy port %s is used by the box itself", ps)
		}
		s = strings.TrimSpace(s)
		if s == "" || len(s) > 20 {
			return c, fmt.Errorf("Decoy port %s needs a short name (e.g. SMB)", ps)
		}
		ports[ps] = s
	}
	c.Tripwire.Ports = ports
	c.Tripwire.Enabled = true
	c.Tripwire.Quarantine = in.Tripwire.Quarantine
	c.Tripwire.QuarantineExempt = nil
	for _, m := range in.Tripwire.Exempt {
		m = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(m, "-", ":")))
		if m == "" {
			continue
		}
		if !macRe.MatchString(m) {
			return c, fmt.Errorf("Exempt list: %q isn't a MAC address (aa:bb:cc:dd:ee:ff)", m)
		}
		c.Tripwire.QuarantineExempt = append(c.Tripwire.QuarantineExempt, m)
	}
	c.Tripwire.Ignore = nil
	for _, ip := range in.Tripwire.Ignore {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if net.ParseIP(ip) == nil {
			return c, fmt.Errorf("Ignore list: %q isn't an IP address", ip)
		}
		c.Tripwire.Ignore = append(c.Tripwire.Ignore, ip)
	}
	if in.Tripwire.Flash < 1 || in.Tripwire.Flash > 1440 || in.Tripwire.Cooldown < 1 || in.Tripwire.Cooldown > 1440 {
		return c, errors.New("Flash and cooldown minutes must be 1-1440")
	}
	c.Tripwire.FlashMinutes, c.Tripwire.CooldownMinutes = in.Tripwire.Flash, in.Tripwire.Cooldown

	c.SSHKeys = nil
	seen := map[string]string{}
	for i, k := range in.SSHKeys {
		name := strings.TrimSpace(k.Name)
		if strings.TrimSpace(k.Key) == "" {
			if name != "" {
				return c, fmt.Errorf("SSH keys: %q has no key pasted in", name)
			}
			continue
		}
		key, fp, comment, err := parseSSHKey(k.Key)
		if err != nil {
			return c, fmt.Errorf("SSH key %d (%s): %v", i+1, orDash(name), err)
		}
		if name == "" {
			name = comment
		}
		if name == "" {
			name = fmt.Sprintf("PC %d", i+1)
		}
		if len(name) > 40 {
			name = name[:40]
		}
		if prev, dup := seen[fp]; dup {
			return c, fmt.Errorf("SSH keys: %q and %q are the same key", prev, name)
		}
		seen[fp] = name
		c.SSHKeys = append(c.SSHKeys, SSHKey{Name: name, Key: key})
	}
	if len(c.SSHKeys) > 50 {
		return c, errors.New("SSH keys: 50 PCs is the limit")
	}

	n := in.Network
	switch n.Mode {
	case "dhcp":
		c.Network = NetCfg{Mode: "dhcp"}
	case "static":
		if !validIPv4(n.IP) || !validIPv4(n.Netmask) {
			return c, errors.New("Static network: IP address and netmask are required")
		}
		if n.Gateway != "" && !validIPv4(n.Gateway) {
			return c, errors.New("Static network: gateway isn't an IP address")
		}
		var dns []string
		for _, d := range n.DNS {
			if d = strings.TrimSpace(d); d != "" {
				if !validIPv4(d) {
					return c, fmt.Errorf("Static network: DNS %q isn't an IP address", d)
				}
				dns = append(dns, d)
			}
		}
		c.Network = NetCfg{Mode: "static", IP: n.IP, Netmask: n.Netmask, Gateway: n.Gateway, DNS: dns}
	default:
		return c, errors.New("Network mode must be dhcp or static")
	}
	return c, nil
}

// ---------- main ----------

func main() {
	flag.StringVar(&cfgPath, "config", "/srv/watchdog/config.json", "config file")
	once := flag.Bool("once", false, "run checks once, print them and exit")
	flag.Parse()
	log.SetFlags(0)

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if loc, err := time.LoadLocation(cfg.Timezone); err == nil {
		time.Local = loc
	}
	if cfg.Auth.Secret == "" {
		cfg.Auth.Secret = randHex(32)
		_ = saveConfig(&cfg)
	}
	if *once {
		for _, r := range runChecks(&cfg, nil) {
			mark := "OK  "
			if !r.OK {
				mark = "DOWN"
			}
			fmt.Printf("%s  %-18s %-22s %-14s %s\n", mark, r.Group, r.Name, r.Value, r.Detail)
		}
		return
	}

	findLEDs()
	stateDir := filepath.Dir(cfgPath)
	store := newStore(filepath.Join(stateDir, "state.json"))
	if cfg.LED {
		setLED(true)
	}
	notifier := cfg.newNotifier()

	var trip *Tripwire
	reevalLED := func() {
		store.mu.Lock()
		alert := false
		maint := store.maintLocked()
		for _, x := range store.results {
			if x.Critical && !x.OK && !x.Muted && !maint {
				alert = true
			}
		}
		flash := alert || trip.Active()
		store.ledFlash = flash
		store.mu.Unlock()
		if cfg.LED {
			setLED(flash)
		}
	}
	if cfg.Tripwire.Enabled {
		trip = startTripwire(&cfg, notifier, reevalLED, filepath.Join(stateDir, "tripwire.json"))
	}

	th := &throttle{fails: map[string][]time.Time{}, alerted: map[string]time.Time{}}
	clientIP := func(r *http.Request) string {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		return strings.TrimPrefix(ip, "::ffff:")
	}
	firstRun := func() bool { cfgMu.Lock(); defer cfgMu.Unlock(); return cfg.Auth.Hash == "" }
	authed := func(r *http.Request) bool {
		cfgMu.Lock()
		s := cfg.Auth.Secret
		cfgMu.Unlock()
		return validCookie(r, s)
	}
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(v)
	}
	// api wraps an authenticated JSON endpoint (POST needs a JSON body, so a plain HTML form
	// on another site can't drive it).
	api := func(method string, h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != method {
				http.Error(w, method+" only", http.StatusMethodNotAllowed)
				return
			}
			if !authed(r) {
				http.Error(w, "log in first", http.StatusUnauthorized)
				return
			}
			if method == http.MethodPost && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "JSON only", http.StatusUnsupportedMediaType)
				return
			}
			h(w, r)
		}
	}
	page := func(name string) []byte { b, _ := webFS.ReadFile("web/" + name); return b }
	serve := func(w http.ResponseWriter, name, ctype string) {
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Frame-Options", "DENY")
		_, _ = w.Write(page(name))
	}
	restartSoon := func(reloadNet bool) {
		go func() {
			time.Sleep(1500 * time.Millisecond)
			if reloadNet {
				log.Printf("reloading network")
				_ = exec.Command("/etc/init.d/network", "reload").Run()
			}
			log.Printf("restarting to apply settings")
			os.Exit(0) // procd starts us again
		}()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/":
			http.NotFound(w, r)
		case firstRun():
			http.Redirect(w, r, "/setup", http.StatusFound)
		case !authed(r):
			http.Redirect(w, r, "/login", http.StatusFound)
		default:
			serve(w, "index.html", "text/html; charset=utf-8")
		}
	})
	mux.HandleFunc("/setup", func(w http.ResponseWriter, r *http.Request) {
		if !firstRun() && !authed(r) {
			http.Redirect(w, r, "/login?next=/setup", http.StatusFound)
			return
		}
		serve(w, "setup.html", "text/html; charset=utf-8")
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if firstRun() {
			http.Redirect(w, r, "/setup", http.StatusFound)
			return
		}
		serve(w, "login.html", "text/html; charset=utf-8")
	})
	mux.HandleFunc("/style.css", func(w http.ResponseWriter, r *http.Request) { serve(w, "style.css", "text/css; charset=utf-8") })
	mux.HandleFunc("/common.js", func(w http.ResponseWriter, r *http.Request) {
		serve(w, "common.js", "text/javascript; charset=utf-8")
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("woof\n")) })

	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		ip := clientIP(r)
		th.mu.Lock()
		locked := len(th.recent(ip)) >= 5
		th.mu.Unlock()
		if locked {
			http.Error(w, "Too many wrong passwords. Try again in 10 minutes.", http.StatusTooManyRequests)
			return
		}
		var req struct {
			Password string `json:"password"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
		cfgMu.Lock()
		a := cfg.Auth
		cfgMu.Unlock()
		if !checkPassword(a, req.Password) {
			th.mu.Lock()
			th.fails[ip] = append(th.fails[ip], time.Now())
			n := len(th.recent(ip))
			sendAlert := n >= 3 && time.Since(th.alerted[ip]) > 30*time.Minute
			if sendAlert {
				th.alerted[ip] = time.Now()
			}
			th.mu.Unlock()
			log.Printf("LOGIN FAILED from %s (%d in 10 min)", ip, n)
			if sendAlert {
				who, mac := lookupClient(&cfg, ip)
				m := ""
				if mac != "" {
					m = "\n**MAC:** " + mac
				}
				notifier.Info("🔑 Someone is guessing the WatchDog password",
					fmt.Sprintf("**Device:** %s\n**IP:** %s%s\n%d wrong passwords in 10 minutes. After 5 it's locked out for 10 minutes.\nIf this wasn't you, have a look at that device.", who, ip, m, n), false)
			}
			time.Sleep(time.Second)
			http.Error(w, "Wrong password", http.StatusUnauthorized)
			return
		}
		th.mu.Lock()
		delete(th.fails, ip)
		th.mu.Unlock()
		issueCookie(w, a.Secret)
		log.Printf("login from %s", ip)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
		w.WriteHeader(http.StatusNoContent)
	})
	// First run: set the password without logging in. Afterwards: needs the current one.
	mux.HandleFunc("/api/password", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		fr := firstRun()
		if !fr && !authed(r) {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		var req struct {
			Current string `json:"current"`
			New     string `json:"new"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if len(req.New) < 8 {
			http.Error(w, "Use at least 8 characters.", http.StatusBadRequest)
			return
		}
		cfgMu.Lock()
		defer cfgMu.Unlock()
		if !fr && !checkPassword(cfg.Auth, req.Current) {
			http.Error(w, "Current password is wrong.", http.StatusForbidden)
			return
		}
		salt := randHex(16)
		cfg.Auth = AuthCfg{Salt: salt, Iter: 20000, Hash: hashPassword(req.New, salt, 20000), Secret: randHex(32)}
		if err := saveConfig(&cfg); err != nil {
			http.Error(w, "save failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		issueCookie(w, cfg.Auth.Secret)
		log.Printf("password %s from %s", map[bool]string{true: "set", false: "changed"}[fr], clientIP(r))
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("/api/status", api(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		tw := trip.Snapshot()
		store.mu.Lock()
		resp := map[string]any{
			"name": cfg.Name, "tripwire": tw, "results": store.results, "last_run": store.lastRun,
			"duration_ms": store.lastDur.Milliseconds(), "started": store.started, "interval": cfg.IntervalSeconds,
			"led": map[bool]string{true: "flashing", false: "solid"}[store.ledFlash], "host": hostname(),
			"version": version, "model": deviceModel(), "net": netInfo(), "unifi_set": len(cfg.Unifi) > 0, "alerts_set": cfg.alertsSet(),
		}
		if store.maintLocked() {
			resp["maintenance"] = map[string]any{"until": store.maintUntil, "by": store.maintBy}
		}
		store.mu.Unlock()
		writeJSON(w, resp)
	}))
	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			api(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
				cfgMu.Lock()
				v := viewSettings(&cfg)
				cfgMu.Unlock()
				writeJSON(w, v)
			})(w, r)
		default:
			api(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
				var in settingsIn
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&in); err != nil {
					http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
					return
				}
				cfgMu.Lock()
				old := cfg
				nc, err := buildConfig(cfg, in)
				if err != nil {
					cfgMu.Unlock()
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				reloadNet, err := applySystem(&old, &nc)
				if err != nil {
					cfgMu.Unlock()
					http.Error(w, "couldn't apply network settings: "+err.Error(), http.StatusInternalServerError)
					return
				}
				if err := saveConfig(&nc); err != nil {
					cfgMu.Unlock()
					http.Error(w, "save failed: "+err.Error(), http.StatusInternalServerError)
					return
				}
				cfgMu.Unlock()
				log.Printf("settings saved from %s (network reload: %v)", clientIP(r), reloadNet)
				writeJSON(w, map[string]any{"restarting": true, "network_changed": reloadNet, "port": listenPort(nc.Listen), "static_ip": nc.Network.IP, "mode": nc.Network.Mode})
				restartSoon(reloadNet)
			})(w, r)
		}
	})
	mux.HandleFunc("/api/unifi/test", api(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			URL    string `json:"url"`
			APIKey string `json:"api_key"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil || strings.TrimSpace(req.URL) == "" {
			http.Error(w, "Enter the console address first.", http.StatusBadRequest)
			return
		}
		u := UnifiCfg{URL: strings.TrimRight(strings.TrimSpace(req.URL), "/"), APIKey: strings.TrimSpace(req.APIKey)}
		if !strings.HasPrefix(u.URL, "http") {
			u.URL = "https://" + u.URL
		}
		if u.APIKey == "" {
			cfgMu.Lock()
			if len(cfg.Unifi) > 0 {
				u.APIKey = cfg.Unifi[0].APIKey
			}
			cfgMu.Unlock()
		}
		if u.APIKey == "" {
			http.Error(w, "Paste the API key first.", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		got, sites, ver, err := unifiProbe(ctx, u)
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": shortErr(err)})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "self_hosted": got.SelfHosted, "sites": sites, "console": ver})
	}))
	mux.HandleFunc("/api/mute", api(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID    string `json:"id"`
			Muted bool   `json:"muted"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.ID == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		store.setMuted(req.ID, req.Muted)
		reevalLED()
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("/api/maintenance", api(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Minutes int `json:"minutes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Minutes < 0 || req.Minutes > 480 {
			http.Error(w, "minutes must be 0-480", http.StatusBadRequest)
			return
		}
		ip := clientIP(r)
		who, _ := lookupClient(&cfg, ip)
		by := who
		if !strings.Contains(who, ip) {
			by = who + " (" + ip + ")"
		}
		d := time.Duration(req.Minutes) * time.Minute
		wasOn := store.setMaint(d, by)
		reevalLED()
		if d > 0 {
			verb := "ON"
			if wasOn {
				verb = "extended"
			}
			notifier.Info("🔧 Maintenance mode "+verb,
				fmt.Sprintf("Down alerts and the flashing light are paused for %d min, until %s.\nStarted from %s.\nThe tripwire is still armed.\n\nIf this wasn't you, someone is trying to blind the dog.",
					req.Minutes, time.Now().Add(d).Format("15:04"), by), false)
		} else if wasOn {
			notifier.Info("✅ Maintenance mode off", "Ended early from "+by+".", true)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("/api/tripwire/clear", api(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		trip.Clear()
		reevalLED()
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("/api/quarantine/release", api(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MAC string `json:"mac"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.MAC == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		q, err := trip.Release(req.MAC)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		ip := clientIP(r)
		who, _ := lookupClient(&cfg, ip)
		log.Printf("quarantine released: %s (%s) by %s %s", q.Device, q.MAC, who, ip)
		notifier.Info("🔓 Quarantine lifted", fmt.Sprintf("%s (%s) is unblocked in UniFi (%s).\nReleased from %s (%s).", q.Device, q.MAC, q.Site, who, ip), false)
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("/api/handoff.md", api(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		cfgMu.Lock()
		c := cfg
		cfgMu.Unlock()
		md := buildHandoff(&c, trip, store)
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="watchdog-handoff-`+time.Now().Format("2006-01-02")+`.md"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(md))
	}))
	mux.HandleFunc("/api/test-alert", api(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		if notifier == nil {
			http.Error(w, "No alerts set up yet: add Teams, Discord or Telegram in Setup", http.StatusServiceUnavailable)
			return
		}
		notifier.Info("🔔 Test alert", "Woof! If you can read this on your phone, alerts from "+cfg.Name+" work.", false)
		w.WriteHeader(http.StatusNoContent)
	}))

	srv := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil {
			log.Fatalf("http: %v", err)
		}
	}()

	cycle := func() {
		store.mu.Lock()
		expired := !store.maintUntil.IsZero() && !store.maintLocked()
		if expired {
			store.maintUntil, store.maintBy = time.Time{}, ""
			store.saveLocked()
		}
		store.mu.Unlock()
		if expired {
			notifier.Info("✅ Maintenance window over", "WatchDog is watching again.", true)
		}
		t := time.Now()
		rs := runChecks(&cfg, notifier)
		downs, ups := store.update(rs, time.Since(t), cfg.AlertAfter)
		reevalLED()
		notifier.Up(ups)
		notifier.Down(downs)
	}
	dnsHost, _, _ := strings.Cut(cfg.alertHost(), ":")
	waitForNetwork(2*time.Minute, dnsHost)
	cycle()
	{
		ni := netInfo()
		desc := fmt.Sprintf("Started on %s (%s).", hostname(), orDash(ni.IP))
		if len(cfg.Unifi) == 0 {
			desc += "\nUniFi isn't set up yet, so devices can't be named or quarantined."
		} else if cfg.Tripwire.Quarantine {
			desc += "\nAuto-quarantine is ON: a device that touches a decoy is blocked at every watched site (" + cfg.Unifi[0].Name + ")."
		}
		if trip != nil {
			var a []string
			for _, x := range trip.armed {
				a = append(a, x.Service+" "+x.Port)
			}
			desc += "\nDecoys: " + strings.Join(a, ", ")
		}
		notifier.Info("🐕 "+cfg.Name+" is on duty", desc+"\n(If you didn't restart it, the box rebooted or settings were saved.)", true)
	}
	log.Printf("WatchDog %q on %s, checking every %ds", cfg.Name, cfg.Listen, cfg.IntervalSeconds)
	tk := time.NewTicker(time.Duration(cfg.IntervalSeconds) * time.Second)
	for range tk.C {
		cycle()
	}
}

// waitForNetwork blocks until the box has a default route AND DNS works (or max
// elapses), so the first sweep after a boot doesn't flag the internet as down.
func waitForNetwork(max time.Duration, host string) {
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		if netInfo().Gateway != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, err := net.DefaultResolver.LookupHost(ctx, host)
			cancel()
			if err == nil {
				return
			}
		}
		time.Sleep(2 * time.Second)
	}
	log.Printf("network/DNS not ready after %s, starting anyway", max)
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}
