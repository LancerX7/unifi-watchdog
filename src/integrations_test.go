package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func byName(rs []Result) map[string]Result {
	m := map[string]Result{}
	for _, r := range rs {
		m[r.Name] = r
	}
	return m
}

func TestUnraid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" || r.Method != http.MethodPost || r.Header.Get("x-api-key") != "k1234567890abcdefXYZ" {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), "parityCheckStatus") {
			w.WriteHeader(400)
			return
		}
		// shaped like Unraid's schema: BigInt as strings, temp null on a spun-down disk
		_, _ = io.WriteString(w, `{"data":{
		  "array":{"state":"STARTED","capacity":{"kilobytes":{"free":"4000000000","used":"6000000000","total":"10000000000"}},
		    "parities":[{"idx":0,"name":"parity","status":"DISK_OK","temp":34,"numErrors":"0","type":"PARITY"}],
		    "disks":[{"idx":1,"name":"disk1","status":"DISK_OK","temp":null,"numErrors":"0","type":"DATA"},
		             {"idx":2,"name":"disk2","status":"DISK_OK","temp":57,"numErrors":"3","type":"DATA"},
		             {"idx":3,"name":"disk3","status":"DISK_NP","temp":null,"numErrors":null,"type":"DATA"}],
		    "caches":[{"idx":30,"name":"cache","status":"DISK_OK","temp":45,"numErrors":0,"type":"CACHE"}],
		    "parityCheckStatus":{"status":"COMPLETED","running":false,"progress":100,"errors":0}},
		  "docker":{"containers":[
		    {"names":["/plex"],"state":"RUNNING","status":"Up 3 days","autoStart":true},
		    {"names":["/sonarr"],"state":"EXITED","status":"Exited (1) 2 hours ago","autoStart":true},
		    {"names":["/handbrake"],"state":"EXITED","status":"Exited (0)","autoStart":true},
		    {"names":["/oneoff"],"state":"EXITED","status":"Exited (0)","autoStart":false}]},
		  "vms":{"domains":[{"name":"HomeAssistant","state":"RUNNING"},{"name":"Win11","state":"SHUTOFF"},{"name":"Broken","state":"CRASHED"}]}}}`)
	}))
	defer srv.Close()
	m, err := validateMonitor(Monitor{Name: "Tower", Type: "unraid", Target: srv.URL, Secret: "k1234567890abcdefXYZ", Ignore: "handbrake"})
	if err != nil {
		t.Fatal(err)
	}
	rs := byName(checkUnraid(context.Background(), m))
	want := map[string]bool{ // name -> OK
		"Array": true, "Disks": false, "Parity": true,
		"Docker · plex": true, "Docker · sonarr": false,
		"VM · HomeAssistant": true, "VM · Win11": false, "VM · Broken": false,
	}
	for n, ok := range want {
		r, there := rs[n]
		if !there {
			t.Fatalf("missing row %q; got %v", n, rs)
		}
		if r.OK != ok {
			t.Errorf("%s: OK=%v want %v (%s)", n, r.OK, ok, r.Detail)
		}
	}
	if _, there := rs["Docker · handbrake"]; there {
		t.Error("ignored container shown")
	}
	if _, there := rs["Docker · oneoff"]; there {
		t.Error("non-autostart container shown")
	}
	if d := rs["Disks"].Detail; !strings.Contains(d, "disk2 3 errors") || !strings.Contains(d, "disk2 57°C") || strings.Contains(d, "disk3") || strings.Contains(d, "cache") {
		t.Errorf("disks detail: %q", d)
	}
	if rs["Array"].Value != "60% used" {
		t.Errorf("array value %q", rs["Array"].Value)
	}
	if rs["VM · Win11"].Critical || !rs["VM · Broken"].Critical {
		t.Error("a switched-off VM shouldn't alert; a crashed one should")
	}
	// wrong key
	m.Secret = "wrongwrongwrongwrong"
	if r := checkUnraid(context.Background(), m); len(r) != 1 || r[0].OK || !strings.Contains(r[0].Detail, "refused") {
		t.Errorf("bad key: %+v", r)
	}
}

func TestProxmox(t *testing.T) {
	tok := "watchdog@pve!monitor=12345678-1234-1234-1234-123456789abc"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken="+tok {
			w.WriteHeader(401)
			return
		}
		_, _ = io.WriteString(w, `{"data":[
		 {"type":"node","node":"pve","status":"online","uptime":90000,"cpu":0.05,"mem":4,"maxmem":16},
		 {"type":"qemu","vmid":101,"name":"server","status":"running","uptime":100,"cpu":0.1,"mem":1,"maxmem":4},
		 {"type":"lxc","vmid":100,"name":"pihole","status":"running","uptime":100,"cpu":0,"mem":1,"maxmem":4},
		 {"type":"qemu","vmid":105,"name":"test","status":"stopped"},
		 {"type":"qemu","vmid":9000,"name":"tmpl","status":"stopped","template":1},
		 {"type":"storage","storage":"local"}]}`)
	}))
	defer srv.Close()
	m, err := validateMonitor(Monitor{Name: "Lab", Type: "proxmox", Target: srv.URL, Secret: tok, Ignore: "105"})
	if err != nil {
		t.Fatal(err)
	}
	rs := checkProxmox(context.Background(), m)
	if len(rs) != 4 || rs[0].Name != "Node pve" || rs[1].Name != "CT 100 · pihole" || rs[3].Name != "VM 105 · test" {
		for _, r := range rs {
			t.Log(r.Name)
		}
		t.Fatal("wrong rows/order")
	}
	if rs[3].Critical || rs[3].OK {
		t.Error("ignored stopped VM should be down but not critical")
	}
	if _, err := validateMonitor(Monitor{Type: "proxmox", Target: "10.0.0.5", Secret: "root:password"}); err == nil {
		t.Error("bad token accepted")
	}
	if m2, _ := validateMonitor(Monitor{Type: "proxmox", Target: "10.0.0.5"}); m2.Target != "https://10.0.0.5:8006" {
		t.Errorf("target %q", m2.Target)
	}
}

func TestPiholeAuthFlow(t *testing.T) {
	logins := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			logins++
			ok := in["password"] == "app-pw"
			_ = json.NewEncoder(w).Encode(map[string]any{"session": map[string]any{"valid": ok, "sid": map[bool]string{true: "SID1"}[ok], "validity": 1800}})
		case "/api/stats/summary", "/api/dns/blocking":
			if r.Header.Get("X-FTL-SID") != "SID1" {
				w.WriteHeader(401)
				return
			}
			if r.URL.Path == "/api/dns/blocking" {
				_, _ = io.WriteString(w, `{"blocking":"disabled","timer":300}`)
				return
			}
			_, _ = io.WriteString(w, `{"queries":{"total":49000,"percent_blocked":15.7},"clients":{"active":29},"gravity":{"domains_being_blocked":81000}}`)
		}
	}))
	defer srv.Close()
	m := Monitor{Name: "Main", Type: "pihole", Target: srv.URL, Secret: "app-pw"}
	for i := 0; i < 3; i++ {
		_, _ = piholeGet(context.Background(), m, "/api/stats/summary", &struct{}{})
	}
	if logins != 1 {
		t.Errorf("should log in once and reuse the session, logged in %d times", logins)
	}
	var bl struct {
		Blocking string `json:"blocking"`
	}
	if _, err := piholeGet(context.Background(), m, "/api/dns/blocking", &bl); err != nil || bl.Blocking != "disabled" {
		t.Fatalf("%v %v", err, bl)
	}
	// no password, Pi-hole has one
	m2 := Monitor{Name: "Main2", Type: "pihole", Target: srv.URL}
	if code, _ := piholeGet(context.Background(), m2, "/api/stats/summary", &struct{}{}); code != 401 {
		t.Errorf("code %d", code)
	}
	if _, err := validateMonitor(Monitor{Type: "pihole", Target: "pi.hole"}); err == nil {
		t.Error("pihole by hostname should ask for the IP")
	}
}

// Monitor secrets: never sent to the browser, kept when the box is left blank, never in the handoff.
func TestMonitorSecrets(t *testing.T) {
	tok := "watchdog@pve!monitor=12345678-1234-1234-1234-SECRETTOKEN0"
	old := defaultConfig()
	old.Monitors = []Monitor{{Name: "Lab", Type: "proxmox", Target: "https://10.0.0.5:8006", Secret: tok},
		{Name: "Tower", Type: "unraid", Target: "http://10.0.0.9", Secret: "SECRETUNRAIDKEY12345"}}
	v := viewSettings(&old)
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "SECRET") {
		t.Fatal("secret sent to the browser")
	}
	in := baseIn()
	in.Monitors = []Monitor{{Name: "Lab", Type: "proxmox", Target: "10.0.0.5"}, {Name: "Tower", Type: "unraid", Target: "http://10.0.0.9"}}
	c, err := buildConfig(old, in)
	if err != nil || c.Monitors[0].Secret != tok || c.Monitors[1].Secret == "" {
		t.Fatalf("blank should keep the saved secret: %v %+v", err, c.Monitors)
	}
	in.Monitors = []Monitor{{Name: "New", Type: "unraid", Target: "http://10.0.0.77"}}
	if _, err := buildConfig(old, in); err == nil {
		t.Error("a new Unraid without a key should be refused")
	}
	md := buildHandoff(&old, nil, newStore(os.DevNull))
	if strings.Contains(md, "SECRET") {
		t.Fatal("secret in handoff")
	}
}
