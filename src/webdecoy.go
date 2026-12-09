package main

// The "Web" decoy: a fake admin sign-in page. Scanners and curious people love a login
// page, and nothing legitimate on the network has any reason to open this one.
//
// - Answers plain HTTP and HTTPS on the same port (it peeks at the first byte; HTTPS
//   uses a self-signed certificate made at startup, like most home gear has).
// - Any page visit is a hit. A sign-in attempt records the USERNAME tried and only the
//   LENGTH of the password: someone might type a real password by mistake, and WatchDog
//   must never store that.
// - Always answers "Incorrect username or password". Nothing can be logged into.
// - Deliberately generic: it doesn't copy any real product's look or name.

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// isWebDecoy: a decoy named Web / HTTP / HTTPS (any case) serves the fake login page.
func isWebDecoy(svc string) bool {
	switch strings.ToLower(strings.TrimSpace(svc)) {
	case "web", "http", "https", "web admin", "admin":
		return true
	}
	return false
}

var (
	decoyCertOnce sync.Once
	decoyCert     tls.Certificate
	decoyCertErr  error
)

func decoyTLS(host string) (*tls.Config, error) {
	decoyCertOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			decoyCertErr = err
			return
		}
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		tpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: host, Organization: []string{"Storage"}},
			NotBefore:    time.Now().Add(-24 * time.Hour),
			NotAfter:     time.Now().AddDate(10, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{host},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			decoyCertErr = err
			return
		}
		decoyCert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	})
	if decoyCertErr != nil {
		return nil, decoyCertErr
	}
	return &tls.Config{Certificates: []tls.Certificate{decoyCert}, MinVersion: tls.VersionTLS10}, nil
}

// peekConn lets us look at the first byte and still hand the whole stream on.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

// webDecoy talks to one connection. It returns what to log ("" = not worth a hit, e.g. a
// browser fetching the icon), and whether to log at all.
func (t *Tripwire) webDecoy(c net.Conn) (said string, hit bool) {
	host := "storage"
	if t.all != nil && t.all.Hostname != "" {
		host = t.all.Hostname
	}
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return "connected, sent nothing", true
	}
	var conn net.Conn = peekConn{c, br}
	scheme := "http"
	if first[0] == 0x16 { // TLS handshake
		cfg, err := decoyTLS(host)
		if err != nil {
			return "TLS (no certificate available)", true
		}
		tc := tls.Server(conn, cfg)
		if err := tc.Handshake(); err != nil {
			return "TLS handshake only (a scanner probing for HTTPS)", true
		}
		conn, scheme = tc, "https"
	}
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(conn, 16<<10)))
	if err != nil {
		return printable([]byte(scheme + ": not HTTP")), true
	}
	path := req.URL.Path
	ua := req.UserAgent()
	tag := fmt.Sprintf("%s %s %s", scheme, req.Method, clip(req.URL.RequestURI(), 60))
	if ua != "" {
		tag += " - " + clip(ua, 60)
	}

	respond := func(code int, body string) {
		fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-store\r\nServer: nginx\r\nConnection: close\r\n\r\n%s",
			code, http.StatusText(code), len(body), body)
	}
	switch {
	case path == "/favicon.ico" || path == "/robots.txt":
		respond(404, "")
		return "", false // the browser fetching extras: already counted by the page visit
	case req.Method == http.MethodPost:
		_ = req.ParseForm()
		user := ""
		pwLen := 0
		for _, k := range []string{"username", "user", "login", "email"} {
			if v := req.PostForm.Get(k); v != "" {
				user = v
				break
			}
		}
		for _, k := range []string{"password", "pass", "passwd", "pwd"} {
			if v := req.PostForm.Get(k); v != "" {
				pwLen = len(v)
				break
			}
		}
		respond(200, loginPage(host, "Incorrect username or password."))
		return printable([]byte(fmt.Sprintf("SIGN-IN ATTEMPT user %q, password %d characters (not stored) - %s", clip(user, 40), pwLen, tag))), true
	default:
		respond(200, loginPage(host, ""))
		return printable([]byte(tag)), true
	}
}

func loginPage(host, msg string) string {
	h := html.EscapeString(host)
	errBox := ""
	if msg != "" {
		errBox = `<div class="e">` + html.EscapeString(msg) + `</div>`
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>` + h + ` - Sign in</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#eef1f5;font:14px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1f2937}
.b{background:#fff;width:320px;padding:32px 28px;border-radius:10px;box-shadow:0 8px 30px rgba(0,0,0,.08)}
h1{font-size:18px;margin:0 0 4px}.s{color:#6b7280;margin:0 0 22px;font-size:13px}
label{display:block;font-size:12px;color:#4b5563;margin:12px 0 4px}
input{width:100%;box-sizing:border-box;padding:9px 10px;border:1px solid #d1d5db;border-radius:6px;font:inherit}
button{margin-top:20px;width:100%;padding:10px;border:0;border-radius:6px;background:#2563eb;color:#fff;font:600 14px system-ui,sans-serif;cursor:pointer}
.e{background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;padding:8px 10px;border-radius:6px;font-size:13px;margin-bottom:6px}
.f{margin-top:18px;color:#9ca3af;font-size:11px;text-align:center}
</style></head><body><form class="b" method="post" action="/login">
<h1>` + h + `</h1><p class="s">Storage Manager · Sign in to continue</p>` + errBox + `
<label for="u">Username</label><input id="u" name="username" autocomplete="username" autofocus>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password">
<button type="submit">Sign in</button><div class="f">Firmware 4.2.1</div></form></body></html>`
}
