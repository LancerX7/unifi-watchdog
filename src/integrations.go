package main

// Integrations for "Things to watch": Proxmox VE, Pi-hole v6 and Unraid (beta).
// All read-only. Secrets live in config.json only.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// doJSON sends a request and decodes a JSON answer. Returns the HTTP status.
func doJSON(ctx context.Context, method, u string, hdr map[string]string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		// never let a URL (which could carry a token in some setups) reach the page
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return 200, json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
}

func pct(a, b int64) string {
	if b <= 0 {
		return "?"
	}
	return fmt.Sprintf("%.0f%%", float64(a)*100/float64(b))
}

func human(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 10_000:
		return fmt.Sprintf("%.0fk", float64(n)/1e3)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	}
	return fmt.Sprintf("%d", n)
}

// ---------- Proxmox VE ----------
//
// Target: https://host:8006. Secret: an API token "user@realm!tokenid=uuid" with the
// PVEAuditor role on "/" (read-only). Shows each node, then every VM and container.
// A guest that isn't running is an alert unless its ID or name is in Ignore.

func checkProxmox(ctx context.Context, m Monitor) []Result {
	g := "Proxmox · " + m.Name
	api := Result{ID: m.id() + ":api", Group: g, Name: "Proxmox API", Critical: true, Link: m.Target}
	if m.Secret == "" {
		api.Detail = "add an API token in Setup"
		return []Result{api}
	}
	var res struct {
		Data []struct {
			Type     string  `json:"type"`
			VMID     int     `json:"vmid"`
			Name     string  `json:"name"`
			Node     string  `json:"node"`
			Status   string  `json:"status"`
			Uptime   int64   `json:"uptime"`
			CPU      float64 `json:"cpu"`
			Mem      int64   `json:"mem"`
			MaxMem   int64   `json:"maxmem"`
			Template int     `json:"template"`
		} `json:"data"`
	}
	t := time.Now()
	code, err := doJSON(ctx, http.MethodGet, m.Target+"/api2/json/cluster/resources", map[string]string{"Authorization": "PVEAPIToken=" + m.Secret}, nil, &res)
	if err != nil {
		api.Latency = time.Since(t).Milliseconds()
		api.Detail = "API query failed — " + shortErr(err)
		if code == 401 {
			api.Detail = "the API token was refused (deleted, expired, or a typo?)"
		}
		return []Result{api}
	}
	ignore := ignoreSet(m.Ignore)
	var nodes, guests []Result
	for _, d := range res.Data {
		switch d.Type {
		case "node":
			r := Result{ID: m.id() + ":node:" + d.Node, Group: g, Name: "Node " + d.Node, Critical: true, Link: m.Target, OK: d.Status == "online"}
			if r.OK {
				r.Detail = fmt.Sprintf("online · up %s · CPU %.0f%% · RAM %s", ago(time.Duration(d.Uptime)*time.Second), d.CPU*100, pct(d.Mem, d.MaxMem))
			} else {
				r.Detail = "node is " + orDash(d.Status)
			}
			nodes = append(nodes, r)
		case "qemu", "lxc":
			if d.Template == 1 {
				continue
			}
			kind := map[string]string{"qemu": "VM", "lxc": "CT"}[d.Type]
			skip := ignore[strconv.Itoa(d.VMID)] || ignore[strings.ToLower(d.Name)]
			r := Result{ID: fmt.Sprintf("%s:%s:%d", m.id(), d.Type, d.VMID), Group: g, Name: fmt.Sprintf("%s %d · %s", kind, d.VMID, d.Name),
				Critical: !skip, OK: d.Status == "running"}
			if r.OK {
				r.Detail = fmt.Sprintf("running · up %s · CPU %.0f%% · RAM %s", ago(time.Duration(d.Uptime)*time.Second), d.CPU*100, pct(d.Mem, d.MaxMem))
			} else {
				r.Detail = d.Status
				if skip {
					r.Detail += " (ignored)"
				}
			}
			guests = append(guests, r)
		}
	}
	if len(nodes) == 0 {
		api.Detail = "the token works but can't see anything: give it the PVEAuditor role on /"
		return []Result{api}
	}
	sort.Slice(guests, func(i, j int) bool { return guests[i].ID < guests[j].ID })
	sort.SliceStable(guests, func(i, j int) bool {
		var a, b int
		fmt.Sscanf(guests[i].Name[3:], "%d", &a)
		fmt.Sscanf(guests[j].Name[3:], "%d", &b)
		return a < b
	})
	return append(nodes, guests...)
}

// ---------- Pi-hole v6 ----------
//
// Target: http://<pihole-ip>[:port]. Secret (optional): the Pi-hole password or, better,
// an "app password" (Settings → Web interface / API). Without one, only the DNS and
// blocking tests run (unless the Pi-hole has no password).

type piSession struct {
	sid   string
	until time.Time
}

var (
	piMu       sync.Mutex
	piSessions = map[string]piSession{} // monitor id -> session
)

func piholeSID(ctx context.Context, m Monitor, fresh bool) (string, error) {
	piMu.Lock()
	s, ok := piSessions[m.id()]
	piMu.Unlock()
	if ok && !fresh && time.Now().Before(s.until) {
		return s.sid, nil
	}
	var res struct {
		Session struct {
			Valid    bool   `json:"valid"`
			SID      string `json:"sid"`
			Validity int    `json:"validity"`
			Message  string `json:"message"`
		} `json:"session"`
	}
	if _, err := doJSON(ctx, http.MethodPost, m.Target+"/api/auth", nil, map[string]string{"password": m.Secret}, &res); err != nil {
		return "", err
	}
	if !res.Session.Valid || res.Session.SID == "" {
		return "", errors.New("password refused")
	}
	v := time.Duration(res.Session.Validity) * time.Second
	if v <= 0 {
		v = 5 * time.Minute
	}
	piMu.Lock()
	// renew well before it expires; each poll extends it anyway
	piSessions[m.id()] = piSession{sid: res.Session.SID, until: time.Now().Add(v / 2)}
	piMu.Unlock()
	return res.Session.SID, nil
}

// piholeGet calls the API, logging in first when a password is set.
func piholeGet(ctx context.Context, m Monitor, path string, out any) (int, error) {
	hdr := map[string]string{}
	if m.Secret != "" {
		sid, err := piholeSID(ctx, m, false)
		if err != nil {
			return 401, err
		}
		hdr["X-FTL-SID"] = sid
	}
	code, err := doJSON(ctx, http.MethodGet, m.Target+path, hdr, nil, out)
	if code == 401 && m.Secret != "" {
		sid, err2 := piholeSID(ctx, m, true)
		if err2 != nil {
			return 401, err2
		}
		hdr["X-FTL-SID"] = sid
		code, err = doJSON(ctx, http.MethodGet, m.Target+path, hdr, nil, out)
	}
	return code, err
}

func checkPihole(ctx context.Context, m Monitor) []Result {
	g := "Pi-hole · " + m.Name
	u, _ := url.Parse(m.Target)
	ip := u.Hostname()
	r := Result{ID: m.id() + ":dns", Group: g, Name: "Answering DNS", Critical: true, Link: m.Target + "/admin/"}
	addrs, d, err := lookup(ctx, ip, "example.com")
	r.Latency = d.Milliseconds()
	if err != nil || len(addrs) == 0 {
		r.Detail = fmt.Sprintf("%s not answering DNS — %s", ip, shortErr(err))
		return []Result{r}
	}
	r.OK, r.Value, r.Detail = true, fmt.Sprintf("%d ms", r.Latency), ip+" resolving"

	// stats + blocking state from the API
	var sum struct {
		Queries struct {
			Total          int64   `json:"total"`
			PercentBlocked float64 `json:"percent_blocked"`
		} `json:"queries"`
		Clients struct {
			Active int `json:"active"`
		} `json:"clients"`
		Gravity struct {
			Domains int64 `json:"domains_being_blocked"`
		} `json:"gravity"`
	}
	st := Result{ID: m.id() + ":stats", Group: g, Name: "Today", Critical: false}
	code, err := piholeGet(ctx, m, "/api/stats/summary", &sum)
	apiOK := err == nil
	switch {
	case apiOK:
		st.OK = true
		st.Value = fmt.Sprintf("%.1f%% blocked", sum.Queries.PercentBlocked)
		st.Detail = fmt.Sprintf("%s queries · %d clients · %s on the blocklist", human(sum.Queries.Total), sum.Clients.Active, human(sum.Gravity.Domains))
	case code == 401 && m.Secret == "":
		st.Detail = "add the Pi-hole's password (or an app password) in Setup to see stats"
	case code == 401:
		st.Detail = "the Pi-hole password was refused"
	case code == 404:
		st.Detail = "no v6 API here (Pi-hole 5 or older?): DNS and blocking are still checked"
	default:
		st.Detail = "API: " + shortErr(err)
	}

	b := Result{ID: m.id() + ":block", Group: g, Name: "Blocking ads", Critical: true}
	var bl struct {
		Blocking string  `json:"blocking"`
		Timer    float64 `json:"timer"`
	}
	if apiOK {
		if _, err := piholeGet(ctx, m, "/api/dns/blocking", &bl); err == nil && bl.Blocking != "" {
			b.OK = bl.Blocking == "enabled"
			b.Detail = "blocking is " + bl.Blocking
			if !b.OK && bl.Timer > 0 {
				b.Detail += fmt.Sprintf(" (back on in %s)", ago(time.Duration(bl.Timer)*time.Second))
			}
			return []Result{r, b, st}
		}
	}
	// no API: ask for a well-known ad domain instead
	ba, _, berr := lookup(ctx, ip, "doubleclick.net")
	switch {
	case berr != nil:
		b.Detail = "test lookup failed — " + shortErr(berr)
	case containsStr(ba, "0.0.0.0") || containsStr(ba, "::"):
		b.OK, b.Detail = true, "ad domains are being blocked"
	default:
		b.Detail = "doubleclick.net resolved to " + strings.Join(ba, ", ") + ": blocking may be off"
	}
	return []Result{r, b, st}
}

func containsStr(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

// ---------- Unraid (BETA) ----------
//
// Target: http://<unraid-ip>. Secret: an API key (Unraid 7.2+ has the API built in;
// older versions need the Unraid Connect plugin). Settings → Management Access → API Keys,
// role VIEWER (read-only). Uses the official GraphQL API at /graphql.
//
// BETA: written from Unraid's published API schema, not yet tested on a real server.

// flexInt reads a number that GraphQL may send as a number, a string or null.
type flexInt struct {
	V   int64
	Set bool
}

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "null" || s == "" || s == "NaN" {
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil // unknown format: treat as not set rather than failing the whole check
	}
	f.V, f.Set = int64(v), true
	return nil
}

type unraidDisk struct {
	Idx       int     `json:"idx"`
	Name      string  `json:"name"`
	Status    string  `json:"status"`
	Temp      flexInt `json:"temp"`
	NumErrors flexInt `json:"numErrors"`
	Type      string  `json:"type"`
}

const unraidQuery = `query WatchDog {
  array {
    state
    capacity { kilobytes { free used total } }
    parities { idx name status temp numErrors type }
    disks { idx name status temp numErrors type }
    caches { idx name status temp numErrors type }
    parityCheckStatus { status running progress errors }
  }
  docker { containers { names state status autoStart } }
  vms { domains { name state } }
}`

func checkUnraid(ctx context.Context, m Monitor) []Result {
	g := "Unraid · " + m.Name + " (beta)"
	api := Result{ID: m.id() + ":api", Group: g, Name: "Unraid API", Critical: true, Link: m.Target}
	if m.Secret == "" {
		api.Detail = "add an API key in Setup"
		return []Result{api}
	}
	var res struct {
		Data struct {
			Array *struct {
				State    string `json:"state"`
				Capacity struct {
					Kilobytes struct {
						Free  string `json:"free"`
						Used  string `json:"used"`
						Total string `json:"total"`
					} `json:"kilobytes"`
				} `json:"capacity"`
				Parities []unraidDisk `json:"parities"`
				Disks    []unraidDisk `json:"disks"`
				Caches   []unraidDisk `json:"caches"`
				Parity   struct {
					Status   string  `json:"status"`
					Running  bool    `json:"running"`
					Progress flexInt `json:"progress"`
					Errors   flexInt `json:"errors"`
				} `json:"parityCheckStatus"`
			} `json:"array"`
			Docker *struct {
				Containers []struct {
					Names     []string `json:"names"`
					State     string   `json:"state"`
					Status    string   `json:"status"`
					AutoStart bool     `json:"autoStart"`
				} `json:"containers"`
			} `json:"docker"`
			VMs *struct {
				Domains []struct {
					Name  string `json:"name"`
					State string `json:"state"`
				} `json:"domains"`
			} `json:"vms"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
			Path    []any  `json:"path"`
		} `json:"errors"`
	}
	t := time.Now()
	code, err := doJSON(ctx, http.MethodPost, m.Target+"/graphql", map[string]string{"x-api-key": m.Secret}, map[string]string{"query": unraidQuery}, &res)
	api.Latency = time.Since(t).Milliseconds()
	switch {
	case code == 401 || code == 403:
		api.Detail = "the API key was refused (deleted, or missing the VIEWER role?)"
		return []Result{api}
	case code == 404:
		api.Detail = "no API at /graphql: Unraid 7.2+ has it built in, older versions need the Unraid Connect plugin"
		return []Result{api}
	case err != nil:
		api.Detail = "API query failed — " + shortErr(err)
		return []Result{api}
	case res.Data.Array == nil:
		msg := "no array data in the answer"
		if len(res.Errors) > 0 {
			msg = res.Errors[0].Message
		}
		api.Detail = "API answered but: " + clip(msg, 160)
		return []Result{api}
	}
	a := res.Data.Array
	var out []Result

	arr := Result{ID: m.id() + ":array", Group: g, Name: "Array", Critical: true, Link: m.Target, OK: a.State == "STARTED"}
	arr.Detail = "array " + strings.ToLower(strings.ReplaceAll(a.State, "_", " "))
	used, _ := strconv.ParseFloat(a.Capacity.Kilobytes.Used, 64)
	total, _ := strconv.ParseFloat(a.Capacity.Kilobytes.Total, 64)
	if total > 0 {
		arr.Value = fmt.Sprintf("%.0f%% used", used*100/total)
		arr.Detail += fmt.Sprintf(" · %.1f of %.1f TB", used/1e9, total/1e9)
	}
	out = append(out, arr)

	// disks: one row; problems are listed by name
	dr := Result{ID: m.id() + ":disks", Group: g, Name: "Disks", Critical: true}
	var problems []string
	n, hottest, hotName := 0, int64(-1), ""
	for _, set := range [][]unraidDisk{a.Parities, a.Disks, a.Caches} {
		for _, d := range set {
			if d.Status == "DISK_NP" { // empty slot
				continue
			}
			n++
			name := orDash(d.Name)
			if d.Status != "DISK_OK" && d.Status != "" {
				problems = append(problems, name+" "+strings.ToLower(strings.TrimPrefix(d.Status, "DISK_")))
			}
			if d.NumErrors.Set && d.NumErrors.V > 0 {
				problems = append(problems, fmt.Sprintf("%s %d errors", name, d.NumErrors.V))
			}
			if d.Temp.Set && d.Temp.V > hottest {
				hottest, hotName = d.Temp.V, name
			}
			// Unraid's own default "critical" temperatures: 55 °C for hard drives, 65 °C for SSDs
			limit := int64(55)
			if d.Type == "CACHE" {
				limit = 65
			}
			if d.Temp.Set && d.Temp.V >= limit {
				problems = append(problems, fmt.Sprintf("%s %d°C", name, d.Temp.V))
			}
		}
	}
	dr.OK = len(problems) == 0
	if dr.OK {
		dr.Value = fmt.Sprintf("%d ok", n)
		dr.Detail = fmt.Sprintf("%d disks healthy", n)
		if hottest >= 0 {
			dr.Detail += fmt.Sprintf(" · hottest %s %d°C", hotName, hottest)
		}
	} else {
		dr.Detail = strings.Join(problems, " · ")
	}
	out = append(out, dr)

	p := a.Parity
	pr := Result{ID: m.id() + ":parity", Group: g, Name: "Parity", Critical: true, OK: true}
	switch {
	case p.Running || p.Status == "RUNNING":
		pr.Value = fmt.Sprintf("%d%%", p.Progress.V)
		pr.Detail = "parity check running"
	case p.Status == "FAILED":
		pr.OK, pr.Detail = false, "the last parity check failed"
	case p.Errors.Set && p.Errors.V > 0:
		pr.OK, pr.Detail = false, fmt.Sprintf("the last parity check found %d errors", p.Errors.V)
	case p.Status == "":
		pr.Detail = "no parity information"
	default:
		pr.Detail = "last check: " + strings.ToLower(strings.ReplaceAll(p.Status, "_", " "))
	}
	if len(a.Parities) == 0 {
		pr.Detail = "no parity disk"
	}
	out = append(out, pr)

	ignore := ignoreSet(m.Ignore)
	if res.Data.Docker != nil {
		var cs []Result
		for _, c := range res.Data.Docker.Containers {
			name := strings.TrimPrefix(strings.Join(c.Names, ","), "/")
			if !c.AutoStart || ignore[strings.ToLower(name)] {
				continue // only containers meant to be running are watched
			}
			r := Result{ID: m.id() + ":ct:" + name, Group: g, Name: "Docker · " + name, Critical: true, OK: c.State == "RUNNING"}
			r.Detail = strings.ToLower(c.State)
			if c.Status != "" {
				r.Detail = c.Status
			}
			cs = append(cs, r)
		}
		sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
		out = append(out, cs...)
	}
	if res.Data.VMs != nil {
		for _, v := range res.Data.VMs.Domains {
			skip := ignore[strings.ToLower(v.Name)]
			r := Result{ID: m.id() + ":vm:" + v.Name, Group: g, Name: "VM · " + v.Name, OK: v.State == "RUNNING" || v.State == "IDLE"}
			r.Detail = strings.ToLower(v.State)
			// a VM that's simply switched off may be on purpose; a crashed or stuck one isn't
			r.Critical = !skip && (r.OK || v.State == "CRASHED" || v.State == "PAUSED" || v.State == "PMSUSPENDED")
			out = append(out, r)
		}
	}
	return out
}
