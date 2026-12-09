// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rylanq/ryprox/internal/backup"
	"github.com/rylanq/ryprox/internal/geo"
	"github.com/rylanq/ryprox/internal/store"
)

func testCert(t *testing.T, notAfter time.Time, names ...string) (certPEM, keyPEM string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func TestWildcardPrivateRoute(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	e.enableSignIn()
	backend := identityBackend(t)
	id := e.privateRoute(admin, "*.apps.example.com", backend.URL, nil)
	sam, _, samSignIn := e.join(admin, "sam", []int64{id})
	_, _, patSignIn := e.join(admin, "pat", nil)
	_ = sam

	cookie, cb := e.open("one.apps.example.com", "/", samSignIn, visitor)
	if cookie == "" {
		t.Fatalf("sign-in to a name under the wildcard failed: %d %s", cb.Code, cb.Body.String())
	}
	if rec := e.site("GET", "one.apps.example.com", "/", cookie, visitor); rec.Code != 200 || !strings.Contains(rec.Body.String(), "sam") {
		t.Fatalf("signed-in request: %d %s", rec.Code, rec.Body.String())
	}
	// Each name under the wildcard has its own session: one site's cookie
	// (which that site's app could read) is worthless on a sibling.
	if rec := e.site("GET", "two.apps.example.com", "/", cookie, visitor); rec.Code == 200 {
		t.Fatal("a cookie for one name was accepted on another")
	}
	if c, _ := e.open("two.apps.example.com", "/", samSignIn, visitor); c == "" {
		t.Fatal("sam could not sign in to a second name")
	}
	if c, rec := e.open("one.apps.example.com", "/", patSignIn, visitor); c != "" || rec.Code == 200 {
		t.Fatal("someone not on the list got in")
	}
	if rec := e.site("GET", "deep.one.apps.example.com", "/", cookie, visitor); rec.Code != http.StatusNotFound {
		t.Fatalf("a wildcard matched two levels: %d", rec.Code)
	}
}

func TestOwnCertificates(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	certPEM, keyPEM := testCert(t, time.Now().Add(24*time.Hour), "*.apps.example.com", "apps.example.com")
	_, otherKey := testCert(t, time.Now().Add(24*time.Hour), "x.example.com")
	oldCert, oldKey := testCert(t, time.Now().Add(-time.Hour), "old.example.com")

	if code, out := admin.post("/api/owncerts", map[string]string{"cert": certPEM, "key": otherKey}); code != 400 || out["field"] != "key" {
		t.Fatalf("mismatched key: %d %v", code, out)
	}
	if code, out := admin.post("/api/owncerts", map[string]string{"cert": oldCert, "key": oldKey}); code != 400 || !strings.Contains(out["error"].(string), "expired") {
		t.Fatalf("expired certificate: %d %v", code, out)
	}
	if code, out := admin.post("/api/owncerts", map[string]string{"cert": "nonsense", "key": keyPEM}); code != 400 || out["field"] != "cert" {
		t.Fatalf("junk certificate: %d %v", code, out)
	}
	code, out := admin.post("/api/owncerts", map[string]string{"cert": certPEM, "key": keyPEM})
	if code != 201 {
		t.Fatalf("upload: %d %v", code, out)
	}
	id := int64(out["id"].(float64))
	_, list := admin.req("GET", "/api/owncerts", nil, nil)
	raw, _ := json.Marshal(list)
	if !strings.Contains(string(raw), `"*.apps.example.com"`) || !strings.Contains(string(raw), `"state":"valid"`) {
		t.Fatalf("list: %s", raw)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), "BEGIN CERTIFICATE") {
		t.Fatalf("the list leaks certificate material: %s", raw)
	}
	// The key is encrypted in the database.
	saved, _ := e.srv.Store.GetCertificate(t.Context(), id)
	if strings.Contains(saved.Key, "PRIVATE KEY") {
		t.Fatal("the private key is stored unencrypted")
	}
	// It is served for names it covers, even with automatic HTTPS off.
	if _, err := e.srv.Certs.GetCertificate(&tls.ClientHelloInfo{ServerName: "one.apps.example.com"}); err != nil {
		t.Fatalf("not served: %v", err)
	}
	if _, err := e.srv.Certs.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example.com"}); err == nil {
		t.Fatal("served for a name it doesn't cover")
	}
	// A wildcard route shows as covered; one without a certificate as missing.
	admin.post("/api/routes", map[string]any{"hostname": "*.apps.example.com", "enabled": true, "config": map[string]any{"targets": []map[string]string{{"url": "http://10.0.0.1"}}}})
	admin.post("/api/routes", map[string]any{"hostname": "*.none.example.com", "enabled": true, "config": map[string]any{"targets": []map[string]string{{"url": "http://10.0.0.1"}}}})
	_, routes := admin.req("GET", "/api/routes", nil, nil)
	states := map[string]any{}
	for _, r := range routes["routes"].([]any) {
		m := r.(map[string]any)
		states[m["hostname"].(string)] = m["cert"].(map[string]any)["state"]
	}
	if states["*.apps.example.com"] != "valid" || states["*.none.example.com"] != "missing" {
		t.Fatalf("route certificate states: %v", states)
	}

	// Followers receive certificates with the rest of the configuration, and
	// a snapshot from an older primary (without the table) still imports.
	snap, err := e.srv.Store.ExportConfig(t.Context())
	if err != nil || len(snap["certificates"]) != 1 {
		t.Fatalf("export: %v %v", err, snap["certificates"])
	}
	js, _ := json.Marshal(snap)
	var wire store.Snapshot
	dec := json.NewDecoder(bytes.NewReader(js))
	dec.UseNumber()
	_ = dec.Decode(&wire)
	other, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if err := other.ImportConfig(t.Context(), wire); err != nil {
		t.Fatalf("import: %v", err)
	}
	if got, _ := other.ListCertificates(t.Context()); len(got) != 1 || got[0].Key != saved.Key {
		t.Fatalf("follower certificates: %+v", got)
	}
	delete(wire, "certificates")
	if err := other.ImportConfig(t.Context(), wire); err != nil {
		t.Fatalf("import from an older primary: %v", err)
	}

	if code, _ := admin.req("DELETE", "/api/owncerts/"+strconv.FormatInt(id, 10), nil, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if _, err := e.srv.Certs.GetCertificate(&tls.ClientHelloInfo{ServerName: "one.apps.example.com"}); err == nil {
		t.Fatal("still served after it was removed")
	}
	// A DNS certificate needs the HTTPS email, valid names and a provider.
	if code, out := admin.post("/api/owncerts/dns", map[string]any{"domains": []string{"*.example.com"}, "dns": map[string]string{"provider": "cloudflare", "token": "t"}}); code != 400 || !strings.Contains(out["error"].(string), "automatic HTTPS") {
		t.Fatalf("dns without email: %d %v", code, out)
	}
	e.enableSignIn()
	if code, out := admin.post("/api/owncerts/dns", map[string]any{"domains": []string{"*.com"}, "dns": map[string]string{"provider": "cloudflare", "token": "t"}}); code != 400 || out["field"] != "domains" {
		t.Fatalf("dns bad name: %d %v", code, out)
	}
	if code, out := admin.post("/api/owncerts/dns", map[string]any{"domains": []string{"*.example.com"}, "dns": map[string]string{"provider": "cloudflare"}}); code != 400 || out["field"] != "dns" {
		t.Fatalf("dns without token: %d %v", code, out)
	}
}

func TestPortRoutesAndRules(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("hello from the service"))
			_ = c.Close()
		}
	}()
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	port := free.Addr().(*net.TCPAddr).Port
	_ = free.Close()
	body := func(access string, extra map[string]any) map[string]any {
		cfg := map[string]any{"kind": "tcp", "forward": map[string]any{"port": port, "address": ln.Addr().String()}, "access": map[string]any{"mode": access}}
		for k, v := range extra {
			cfg[k] = v
		}
		return map[string]any{"hostname": "ignored.example.com", "enabled": true, "config": cfg}
	}
	// Opening a port is an explicit choice, like making a route public.
	if code, out := admin.post("/api/routes", body("private", nil)); code != 400 || out["field"] != "access.mode" {
		t.Fatalf("private port: %d %v", code, out)
	}
	code, out := admin.post("/api/routes", body("public", nil))
	if code != 201 || out["hostname"] != "tcp:"+strconv.Itoa(port) {
		t.Fatalf("create: %d %v", code, out)
	}
	id := strconv.Itoa(int(out["id"].(float64)))
	if code, _ := admin.post("/api/routes", body("public", nil)); code == 201 {
		t.Fatal("the same port was added twice")
	}
	read := func() string {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
		if err != nil {
			return "refused"
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b)
	}
	if got := read(); got != "hello from the service" {
		t.Fatalf("forwarded: %q", got)
	}
	if code, out := admin.req("PUT", "/api/routes/"+id, body("public", map[string]any{"rules": map[string]any{"mode": "allow", "addresses": []string{"10.9.9.9"}}}), nil); code != 200 {
		t.Fatalf("add rules: %d %v", code, out)
	}
	if got := read(); got != "" {
		t.Fatalf("an address off the allow list got through: %q", got)
	}
	admin.post("/api/routes/"+id+"/enabled", map[string]bool{"enabled": false})
	if got := read(); got != "refused" {
		t.Fatalf("the port stayed open after the route was turned off: %q", got)
	}

	for name, rules := range map[string]map[string]any{
		"bad range":   {"mode": "block", "addresses": []string{"10.0.0.0/99"}},
		"bad country": {"mode": "block", "countries": []string{"Germany"}},
		"empty allow": {"mode": "allow"},
		"bad mode":    {"mode": "sometimes"},
	} {
		code, out := admin.post("/api/routes", map[string]any{"hostname": "r.example.com", "config": map[string]any{"targets": []map[string]string{{"url": "http://10.0.0.1"}}, "rules": rules}})
		if code != 400 || !strings.HasPrefix(out["field"].(string), "rules.") {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	code, out = admin.post("/api/routes", map[string]any{"hostname": "r.example.com", "config": map[string]any{"targets": []map[string]string{{"url": "http://10.0.0.1"}},
		"rules": map[string]any{"mode": "block", "addresses": []string{" 10.1.2.3/8 ", "::ffff:192.0.2.1"}, "countries": []string{"de", "DE"}}}})
	rules, _ := json.Marshal(out["config"].(map[string]any)["rules"])
	if code != 201 || string(rules) != `{"addresses":["10.0.0.0/8","192.0.2.1"],"countries":["DE"],"mode":"block"}` {
		t.Fatalf("normalised rules: %d %s", code, rules)
	}
	if code, out := admin.post("/api/routes", map[string]any{"hostname": "u.example.com", "config": map[string]any{"kind": "udp", "access": map[string]any{"mode": "public"},
		"forward": map[string]any{"port": 5000, "address": "10.0.0.1:5000", "site": 3}}}); code != 400 || out["field"] != "forward.site" {
		t.Fatalf("udp through a site: %d %v", code, out)
	}
}

func TestCountryRules(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	raw, err := os.ReadFile("../geo/testdata/country-test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	dl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer dl.Close()
	e.srv.Geo = geo.New(filepath.Join(t.TempDir(), "geo"), e.srv.Log)
	defer e.srv.Geo.Close()
	e.engine.SetGeo(e.srv.Geo.Country)
	backend := identityBackend(t)
	admin.post("/api/routes", map[string]any{"hostname": "de.example.com", "enabled": true, "config": map[string]any{"targets": []map[string]string{{"url": backend.URL}},
		"access": map[string]any{"mode": "public"}, "rules": map[string]any{"mode": "allow", "countries": []string{"DE"}}}})
	// Without the database nobody matches a country.
	if rec := e.site("GET", "de.example.com", "/", "", "203.0.113.9:1000"); rec.Code != http.StatusForbidden {
		t.Fatalf("before the database: %d", rec.Code)
	}
	if code, out := admin.req("PUT", "/api/geo", map[string]string{"url": "ftp://nope"}, nil); code != 400 || out["field"] != "url" {
		t.Fatalf("bad address: %d %v", code, out)
	}
	code, out := admin.req("PUT", "/api/geo", map[string]string{"url": dl.URL + "/country.mmdb"}, nil)
	if code != 200 || out["status"].(map[string]any)["loaded"] != true {
		t.Fatalf("download: %d %v", code, out)
	}
	if rec := e.site("GET", "de.example.com", "/", "", "203.0.113.9:1000"); rec.Code != 200 {
		t.Fatalf("a German address was refused: %d", rec.Code)
	}
	if rec := e.site("GET", "de.example.com", "/", "", "198.51.100.9:1000"); rec.Code != http.StatusForbidden {
		t.Fatalf("a French address got in: %d", rec.Code)
	}
	_, tr := admin.req("GET", "/api/traffic", nil, nil)
	day := tr["day"].(map[string]any)
	if day["requests"].(float64) != 3 || day["refused"].(float64) != 2 || len(tr["recent"].([]any)) != 3 {
		t.Fatalf("traffic: %v", tr)
	}
}

func TestBackupDownload(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	admin.post("/api/routes", map[string]any{"hostname": "kept.example.com", "config": map[string]any{"targets": []map[string]string{{"url": "http://10.0.0.1"}}}})
	if code, out := admin.post("/api/backup", map[string]string{"password": "wrong", "passphrase": "a long passphrase"}); code != 400 || out["field"] != "password" {
		t.Fatalf("wrong password: %d %v", code, out)
	}
	if code, out := admin.post("/api/backup", map[string]string{"password": pw, "passphrase": "short"}); code != 400 || out["field"] != "passphrase" {
		t.Fatalf("short passphrase: %d %v", code, out)
	}
	if code, _ := e.client().post("/api/backup", map[string]string{"password": pw, "passphrase": "a long passphrase"}); code != 401 {
		t.Fatalf("without a session: %d", code)
	}
	b, _ := json.Marshal(map[string]string{"password": pw, "passphrase": "a long passphrase"})
	req, _ := http.NewRequestWithContext(t.Context(), "POST", e.ts.URL+"/api/backup", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RyProx", "1")
	resp, err := admin.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Disposition"), ".rybackup") {
		t.Fatalf("download: %d %s", resp.StatusCode, data)
	}
	dir := t.TempDir()
	if _, err := backup.Unpack(data, "a long passphrase", dir, false); err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(t.Context(), filepath.Join(dir, "ryprox.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restored.Close() }()
	routes, _ := restored.ListRoutes(t.Context())
	if len(routes) != 1 || routes[0].Hostname != "kept.example.com" {
		t.Fatalf("restored routes: %+v", routes)
	}
	if left, _ := filepath.Glob(filepath.Join(e.srv.DataDir, ".backup-*")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

// smtpSink accepts messages without encryption and hands each one over.
func smtpSink(t *testing.T) (int, chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
				say("220 test")
				var all strings.Builder
				data := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					all.WriteString(line)
					switch {
					case data && line == ".\r\n":
						data = false
						say("250 ok")
					case data:
					case strings.HasPrefix(line, "EHLO"):
						say("250 test")
					case strings.HasPrefix(line, "DATA"):
						data = true
						say("354 go")
					case strings.HasPrefix(line, "QUIT"):
						say("221 bye")
						got <- all.String()
						return
					default:
						say("250 ok")
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestMailLinks(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	e.enableSignIn()
	link := "https://" + signInHost + "/.ryprox/invite#" + strings.Repeat("a", 43)
	if code, _ := admin.post("/api/mail/link", map[string]any{"to": "sam@example.org", "url": link}); code != 400 {
		t.Fatalf("mail sent without a mail server: %d", code)
	}
	port, got := smtpSink(t)
	cfg := map[string]any{"host": "127.0.0.1", "port": port, "security": "none", "username": "", "password": "", "from": "RyProx <ryprox@example.com>"}
	if code, out := admin.req("PUT", "/api/mail", cfg, nil); code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	if code, out := admin.req("PUT", "/api/mail", map[string]any{"host": "smtp.example.com", "from": "nope"}, nil); code != 400 || out["field"] != "from" {
		t.Fatalf("bad sender: %d %v", code, out)
	}
	// Only links to this server's own sign-in page are ever emailed.
	for _, bad := range []string{"https://evil.example.net/.ryprox/invite#" + strings.Repeat("a", 43), "https://" + signInHost + "/.ryprox/invite#short",
		"https://" + signInHost + "/.ryprox/invite#" + strings.Repeat("a", 43) + "\r\nBcc: x@example.net", "http://" + signInHost + "/.ryprox/invite#" + strings.Repeat("a", 43)} {
		if code, _ := admin.post("/api/mail/link", map[string]any{"to": "sam@example.org", "url": bad}); code != 400 {
			t.Errorf("emailed %q: %d", bad, code)
		}
	}
	if code, out := admin.post("/api/mail/link", map[string]any{"to": "not-an-address", "url": link}); code != 400 || out["field"] != "to" {
		t.Fatalf("bad recipient: %d %v", code, out)
	}
	if code, out := admin.post("/api/mail/link", map[string]any{"to": "sam@example.org", "url": link, "reset": true}); code != 200 {
		t.Fatalf("send: %d %v", code, out)
	}
	msg := <-got
	if !strings.Contains(msg, link) || !strings.Contains(msg, "RCPT TO:<sam@example.org>") || !strings.Contains(msg, "Reset your sign-in") {
		t.Fatalf("message:\n%s", msg)
	}
	if code, _ := admin.post("/api/mail/test", map[string]any{"to": "me@example.org"}); code != 200 {
		t.Fatalf("test message: %d", code)
	}
	<-got

	// The password is stored encrypted, never returned, and kept only for
	// the same server and account.
	cfg["username"], cfg["password"] = "user", "smtp-secret"
	admin.req("PUT", "/api/mail", cfg, nil)
	raw, _ := e.srv.Store.GetJSONSetting(t.Context(), mailKey)
	_, view := admin.req("GET", "/api/mail", nil, nil)
	shown, _ := json.Marshal(view)
	if strings.Contains(raw, "smtp-secret") || strings.Contains(string(shown), "smtp-secret") || view["hasPassword"] != true {
		t.Fatalf("password handling: saved %s, shown %s", raw, shown)
	}
	cfg["password"] = ""
	admin.req("PUT", "/api/mail", cfg, nil)
	if c, _ := e.srv.mailConfig(t.Context()); c.Password != "smtp-secret" {
		t.Fatal("an empty password should keep the saved one")
	}
	cfg["host"] = "localhost"
	admin.req("PUT", "/api/mail", cfg, nil)
	if c, _ := e.srv.mailConfig(t.Context()); c.Password != "" {
		t.Fatal("the saved password would be sent to a different mail server")
	}
	// At most 30 messages an hour.
	e.srv.mu.Lock()
	for range 30 {
		e.srv.mailSent = append(e.srv.mailSent, time.Now())
	}
	e.srv.mu.Unlock()
	if code, _ := admin.post("/api/mail/test", map[string]any{"to": "me@example.org"}); code != http.StatusTooManyRequests {
		t.Fatalf("hourly limit: %d", code)
	}
}
