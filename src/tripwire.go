package main

// Tripwire: decoy services nothing on the LAN should ever touch. Any connection is
// either a scan / compromised device or the user testing. A hit sends an instant
// alert (Teams, Discord, Telegram) (max one per source IP per cooldown) and flashes the LED for a while.
// Nobody can log in: each decoy sends a banner, reads what the visitor says, hangs up.

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TripwireCfg struct {
	Enabled         bool              `json:"enabled"`
	Ports           map[string]string `json:"ports"` // "23": "Telnet"
	Ignore          []string          `json:"ignore"`
	FlashMinutes    int               `json:"flash_minutes"`
	CooldownMinutes int               `json:"cooldown_minutes"`
	// Quarantine: block the device that touched a decoy in UniFi straight away.
	Quarantine       bool     `json:"quarantine"`
	QuarantineExempt []string `json:"quarantine_exempt"` // MACs never blocked
}

// Quarantined is a device WatchDog blocked in UniFi after a tripwire hit.
type Quarantined struct {
	MAC    string    `json:"mac"`
	Device string    `json:"device"`
	IP     string    `json:"ip"`
	Site   string    `json:"site"`  // where it was seen ("Head Office"), or "" if unknown
	Sites  int       `json:"sites"` // how many sites it is blocked at
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// banners make the decoys look real enough for a scanner to talk to them
var tripBanners = map[string]string{
	"FTP":    "220 (vsFTPd 3.0.3)\r\n",
	"Telnet": "\r\nUbuntu 18.04.6 LTS\r\nserver login: ",
	"SSH":    "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n",
	"VNC":    "RFB 003.008\n",
}

type TripHit struct {
	Time    time.Time `json:"time"`
	IP      string    `json:"ip"`
	Device  string    `json:"device"`
	MAC     string    `json:"mac"`
	Service string    `json:"service"`
	Port    string    `json:"port"`
	Said    string    `json:"said"`
}

type TripArmed struct {
	Service string `json:"service"`
	Port    string `json:"port"`
}

type Tripwire struct {
	cfg      TripwireCfg
	all      *Config
	notifier *Notifier
	onHit    func()
	file     string
	mu       sync.Mutex
	lastHit  time.Time // drives the LED; zeroed by Clear
	lastSent map[string]time.Time
	ignore   map[string]bool
	hits     []TripHit
	armed    []TripArmed
	who      map[string]whoCache
	quar     []Quarantined
}

type whoCache struct {
	name, mac string
	at        time.Time
}

const maxHits = 100

func startTripwire(all *Config, n *Notifier, onHit func(), file string) *Tripwire {
	c := all.Tripwire
	if c.FlashMinutes <= 0 {
		c.FlashMinutes = 60
	}
	if c.CooldownMinutes <= 0 {
		c.CooldownMinutes = 10
	}
	t := &Tripwire{cfg: c, all: all, notifier: n, onHit: onHit, file: file,
		lastSent: map[string]time.Time{}, ignore: map[string]bool{"127.0.0.1": true, "::1": true}, who: map[string]whoCache{}}
	for _, ip := range c.Ignore {
		t.ignore[ip] = true
	}
	if b, err := os.ReadFile(file); err == nil {
		var saved struct {
			Hits        []TripHit     `json:"hits"`
			LastHit     time.Time     `json:"last_hit"`
			Quarantined []Quarantined `json:"quarantined"`
		}
		if json.Unmarshal(b, &saved) == nil {
			t.hits, t.lastHit, t.quar = saved.Hits, saved.LastHit, saved.Quarantined
		}
	}
	ports := make([]string, 0, len(c.Ports))
	for p := range c.Ports {
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool { a, _ := strconv.Atoi(ports[i]); b, _ := strconv.Atoi(ports[j]); return a < b })
	var names []string
	for _, port := range ports {
		svc := c.Ports[port]
		ln, err := net.Listen("tcp", ":"+port)
		if err != nil {
			log.Printf("tripwire: can't listen on %s (%s): %v", port, svc, err)
			continue
		}
		t.armed = append(t.armed, TripArmed{Service: svc, Port: port})
		names = append(names, svc+" "+port)
		go t.serve(ln, port, svc)
	}
	log.Printf("tripwire armed: %s", strings.Join(names, ", "))
	return t
}

// Snapshot for the status page (newest hit first).
func (t *Tripwire) Snapshot() map[string]any {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	hits := make([]TripHit, 0, len(t.hits))
	for i := len(t.hits) - 1; i >= 0 && len(hits) < 25; i-- {
		hits = append(hits, t.hits[i])
	}
	active := !t.lastHit.IsZero() && time.Since(t.lastHit) < time.Duration(t.cfg.FlashMinutes)*time.Minute
	return map[string]any{"armed": t.armed, "active": active, "last_hit": t.lastHit, "hits": hits,
		"total": len(t.hits), "flash_minutes": t.cfg.FlashMinutes,
		"quarantine": t.cfg.Quarantine, "quarantined": append([]Quarantined{}, t.quar...)}
}

// Clear stops the flashing (the hit history stays).
func (t *Tripwire) Clear() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.lastHit = time.Time{}
	t.saveLocked()
	t.mu.Unlock()
}

func (t *Tripwire) saveLocked() {
	b, _ := json.MarshalIndent(map[string]any{"hits": t.hits, "last_hit": t.lastHit, "quarantined": t.quar}, "", " ")
	tmp := t.file + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, t.file)
	}
}

func (t *Tripwire) whoIs(ip string) (string, string) {
	t.mu.Lock()
	c, ok := t.who[ip]
	t.mu.Unlock()
	if ok && time.Since(c.at) < 10*time.Minute {
		return c.name, c.mac
	}
	name, mac := lookupClient(t.all, ip)
	t.mu.Lock()
	t.who[ip] = whoCache{name: name, mac: mac, at: time.Now()}
	t.mu.Unlock()
	return name, mac
}

func (t *Tripwire) Active() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.lastHit.IsZero() && time.Since(t.lastHit) < time.Duration(t.cfg.FlashMinutes)*time.Minute
}

func (t *Tripwire) serve(ln net.Listener, port, svc string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		go t.handle(c, port, svc)
	}
}

func (t *Tripwire) handle(c net.Conn, port, svc string) {
	defer c.Close()
	src, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	src = strings.TrimPrefix(src, "::ffff:")
	if t.ignore[src] {
		return
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	var said string
	if isWebDecoy(svc) {
		var hit bool
		if said, hit = t.webDecoy(c); !hit {
			return
		}
	} else {
		if b, ok := tripBanners[svc]; ok {
			_, _ = c.Write([]byte(b))
		}
		buf := make([]byte, 512)
		n, _ := c.Read(buf)
		said = printable(buf[:n])
	}

	who, mac := t.whoIs(src)
	log.Printf("TRIPWIRE HIT: %s (%s %s) -> %s (%s) said %q", src, who, mac, svc, port, said)
	t.mu.Lock()
	now := time.Now()
	t.lastHit = now
	t.hits = append(t.hits, TripHit{Time: now, IP: src, Device: who, MAC: mac, Service: svc, Port: port, Said: clip(said, 200)})
	if len(t.hits) > maxHits {
		t.hits = t.hits[len(t.hits)-maxHits:]
	}
	t.saveLocked()
	last := t.lastSent[src]
	send := time.Since(last) >= time.Duration(t.cfg.CooldownMinutes)*time.Minute
	if send {
		t.lastSent[src] = now
	}
	t.mu.Unlock()
	if t.onHit != nil {
		t.onHit()
	}
	qmsg := t.quarantine(src, who, mac, svc+" "+port)
	if send || strings.HasPrefix(qmsg, "⛔") {
		t.alert(src, port, svc, said, who, mac, qmsg)
	}
}

// quarantine blocks the device's MAC at every watched UniFi site. It returns a line for
// the alert ("" when quarantine is off or the device is already blocked).
func (t *Tripwire) quarantine(ip, who, mac, reason string) string {
	if !t.cfg.Quarantine {
		return ""
	}
	if len(t.all.Unifi) == 0 {
		return "⚠️ Not quarantined: no UniFi console is set up on the WatchDog page."
	}
	if mac == "" {
		cands := findClients(t.all, ip, "")
		if len(cands) > 1 {
			var l []string
			for _, c := range cands {
				l = append(l, c.Name+" "+c.MAC+" at "+c.Site.label())
			}
			return "⚠️ Not quarantined: " + ip + " matches devices at more than one site, so WatchDog won't guess: " + strings.Join(l, "; ") + ". Block the right one in UniFi yourself."
		}
		return "⚠️ Not quarantined: UniFi doesn't know which device has " + ip + " (it may be behind a router or NAT). Find it and pull its cable/Wi-Fi."
	}
	for _, e := range t.cfg.QuarantineExempt {
		if strings.EqualFold(e, mac) {
			return "ℹ️ Not quarantined: " + mac + " is on the never-block list."
		}
	}
	t.mu.Lock()
	for _, q := range t.quar {
		if strings.EqualFold(q.MAC, mac) {
			t.mu.Unlock()
			return ""
		}
	}
	t.mu.Unlock()
	res := stamgrEverywhere(t.all, "block-sta", mac)
	var ok, bad []string
	for _, r := range res {
		if r.Err == nil {
			ok = append(ok, r.Site.label())
		} else {
			bad = append(bad, r.Site.label()+" ("+shortErr(r.Err)+")")
		}
	}
	site := ""
	if i := strings.LastIndex(who, " ("); i >= 0 && strings.HasSuffix(who, ")") {
		site = who[i+2 : len(who)-1]
	}
	if len(ok) == 0 {
		log.Printf("QUARANTINE FAILED %s %s: %v", who, mac, bad)
		detail := "no sites"
		if len(bad) > 0 {
			detail = clip(strings.Join(bad, ", "), 300)
		}
		return "⚠️ Quarantine FAILED (" + detail + "). Block " + mac + " in UniFi yourself NOW."
	}
	log.Printf("QUARANTINED %s (%s %s) at %d site(s), failed at %d", who, ip, mac, len(ok), len(bad))
	t.mu.Lock()
	t.quar = append(t.quar, Quarantined{MAC: mac, Device: who, IP: ip, Site: site, Sites: len(ok), At: time.Now(), Reason: reason})
	t.saveLocked()
	t.mu.Unlock()
	msg := fmt.Sprintf("⛔ **QUARANTINED:** %s is now blocked at all %d UniFi sites, so it can't get on at any office.", mac, len(ok))
	if len(bad) > 0 {
		msg = fmt.Sprintf("⛔ **QUARANTINED:** %s is blocked at %d site(s). ⚠️ Couldn't block it at: %s", mac, len(ok), clip(strings.Join(bad, ", "), 300))
	}
	return msg + "\nUnblock it from the WatchDog page once you know it's clean."
}

// Release unblocks a quarantined device at every watched site.
func (t *Tripwire) Release(mac string) (Quarantined, error) {
	if t == nil {
		return Quarantined{}, fmt.Errorf("tripwire off")
	}
	t.mu.Lock()
	idx := -1
	for i, q := range t.quar {
		if strings.EqualFold(q.MAC, mac) {
			idx = i
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		return Quarantined{}, fmt.Errorf("not quarantined")
	}
	q := t.quar[idx]
	t.mu.Unlock()
	res := stamgrEverywhere(t.all, "unblock-sta", q.MAC)
	var bad []string
	for _, r := range res {
		if r.Err != nil {
			bad = append(bad, r.Site.label()+": "+shortErr(r.Err))
		}
	}
	if len(res) == 0 || len(bad) == len(res) {
		return q, fmt.Errorf("UniFi refused at every site: %s", clip(strings.Join(bad, ", "), 300))
	}
	t.mu.Lock()
	for i, x := range t.quar {
		if strings.EqualFold(x.MAC, mac) {
			t.quar = append(t.quar[:i], t.quar[i+1:]...)
			break
		}
	}
	t.saveLocked()
	t.mu.Unlock()
	q.Sites = len(res) - len(bad)
	return q, nil
}

func (t *Tripwire) alert(src, port, svc, said, who, mac, qmsg string) {
	title := fmt.Sprintf("🚨 Tripwire: %s touched fake %s (%s)", who, svc, port)
	where := "routed in from another network"
	if isOnLink(src) {
		where = "on the same network as WatchDog"
	}
	desc := fmt.Sprintf("**Device:** %s\n**IP:** %s (%s)", who, src, where)
	if mac != "" {
		desc += "\n**MAC:** " + mac
	}
	if said != "" {
		desc += "\n**It sent:** `" + clip(strings.ReplaceAll(said, "`", "'"), 150) + "`"
	}
	if qmsg != "" {
		desc += "\n\n" + qmsg
	}
	desc += fmt.Sprintf("\n\nNothing on your network should ever connect here. If it wasn't you, check that device. The WatchDog light flashes for %d min (or until you press Clear on the WatchDog page). Repeat hits from this IP are logged on the page but don't re-alert for %d min.",
		t.cfg.FlashMinutes, t.cfg.CooldownMinutes)
	if t.notifier != nil {
		t.notifier.enqueue(alertMsg{Title: title, Level: lvlBad, Text: desc})
	}
}

// mdSafe stops whatever a scanner sent from being read as markdown in the alert.
var mdSafe = strings.NewReplacer("*", "·", "_", "·", "[", "(", "]", ")", "`", "'", "<", "‹", ">", "›")

func printable(b []byte) string {
	var sb strings.Builder
	for _, r := range string(b) {
		switch {
		case r == '\r' || r == '\n':
			sb.WriteString(" ")
		case r >= 32 && r < 127:
			sb.WriteRune(r)
		default:
			sb.WriteString(".")
		}
	}
	return strings.TrimSpace(sb.String())
}
