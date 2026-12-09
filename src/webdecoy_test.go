package main

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startWebDecoy runs one "Web" decoy on a random local port and returns its address.
func startWebDecoy(t *testing.T) (string, *Tripwire) {
	cfg := defaultConfig()
	cfg.Hostname = "backup-srv"
	tw := &Tripwire{cfg: TripwireCfg{FlashMinutes: 1, CooldownMinutes: 10}, all: &cfg,
		file: filepath.Join(t.TempDir(), "tw.json"), lastSent: map[string]time.Time{}, ignore: map[string]bool{}, who: map[string]whoCache{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go tw.serve(ln, "8443", "Web")
	return ln.Addr().String(), tw
}

func lastSaid(tw *Tripwire) string {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if len(tw.hits) == 0 {
		return ""
	}
	return tw.hits[len(tw.hits)-1].Said
}

func TestWebDecoy(t *testing.T) {
	addr, tw := startWebDecoy(t)
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	for _, scheme := range []string{"http", "https"} {
		resp, err := cl.Get(scheme + "://" + addr + "/")
		if err != nil {
			t.Fatalf("%s: %v", scheme, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), "backup-srv") || !strings.Contains(string(b), "Sign in") {
			t.Fatalf("%s page: %s", scheme, b)
		}
		time.Sleep(100 * time.Millisecond)
		if s := lastSaid(tw); !strings.HasPrefix(s, scheme+" GET /") {
			t.Fatalf("%s hit: %q", scheme, s)
		}
	}

	resp, err := cl.PostForm("https://"+addr+"/login", url.Values{"username": {"admin"}, "password": {"Hunter2-secret"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "Incorrect username or password") {
		t.Fatal("no error shown")
	}
	time.Sleep(100 * time.Millisecond)
	s := lastSaid(tw)
	if !strings.Contains(s, `user "admin"`) || !strings.Contains(s, "14 characters") {
		t.Fatalf("attempt not recorded right: %q", s)
	}
	tw.mu.Lock()
	for _, h := range tw.hits {
		if strings.Contains(h.Said, "Hunter2") {
			t.Fatal("PASSWORD STORED")
		}
	}
	n := len(tw.hits)
	tw.mu.Unlock()
	raw, _ := os.ReadFile(tw.file)
	if strings.Contains(string(raw), "Hunter2") {
		t.Fatal("password written to disk")
	}

	// the browser's favicon fetch isn't a separate hit
	if r, err := cl.Get("http://" + addr + "/favicon.ico"); err == nil {
		r.Body.Close()
	}
	time.Sleep(100 * time.Millisecond)
	tw.mu.Lock()
	if len(tw.hits) != n {
		t.Error("favicon counted as a hit")
	}
	tw.mu.Unlock()
}
