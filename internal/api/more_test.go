// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rylanq/ryprox/internal/version"
)

func TestRealIPBehindProxy(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	for _, bad := range []string{"0.0.0.0/0", "::/0", "100.0.0.0/7", "nonsense"} {
		if code, out := admin.req("PUT", "/api/proxies", map[string]any{"ranges": []string{bad}}, nil); code != 400 || out["field"] != "ranges" {
			t.Errorf("%s accepted: %d %v", bad, code, out)
		}
	}
	seen := func(peer, xff string) string {
		var got string
		h := e.srv.RealIP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got, _, _ = net.SplitHostPort(r.RemoteAddr) }))
		req := httptest.NewRequest("GET", "http://x/", nil)
		req.RemoteAddr = peer
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		return got
	}
	// With nothing trusted the header is never believed.
	if got := seen("10.0.0.1:99", "203.0.113.5"); got != "10.0.0.1" {
		t.Fatalf("header believed without a trusted proxy: %s", got)
	}
	if code, _ := admin.req("PUT", "/api/proxies", map[string]any{"cloudflare": true, "ranges": []string{"10.0.0.0/8", "192.0.2.77"}}, nil); code != 200 {
		t.Fatal("save failed")
	}
	cases := []struct{ peer, xff, want string }{
		{"10.0.0.1:99", "203.0.113.5", "203.0.113.5"},
		{"198.51.100.1:99", "1.2.3.4", "198.51.100.1"},                   // not a trusted proxy: header ignored
		{"10.0.0.1:99", "6.6.6.6, 203.0.113.5, 10.0.0.2", "203.0.113.5"}, // a forged entry on the left is ignored
		{"10.0.0.1:99", "not-an-address", "10.0.0.1"},
		{"10.0.0.1:99", "", "10.0.0.1"},
		{"10.0.0.1:99", "10.0.0.3, 10.0.0.2", "10.0.0.3"},      // all trusted: the first hop
		{"173.245.48.9:443", "2001:db8::7", "2001:db8::7"},     // Cloudflare
		{"[2606:4700::1]:443", "203.0.113.8", "203.0.113.8"},   // Cloudflare over IPv6
		{"[::ffff:10.0.0.1]:99", "203.0.113.5", "203.0.113.5"}, // IPv4 on an IPv6 socket
		{"192.0.2.77:1", "::ffff:203.0.113.5", "203.0.113.5"},
	}
	for _, c := range cases {
		if got := seen(c.peer, c.xff); got != c.want {
			t.Errorf("peer %s, header %q: saw %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
	// Rules then act on the visitor's address, not the proxy's.
	backend := identityBackend(t)
	admin.post("/api/routes", map[string]any{"hostname": "app.example.com", "enabled": true, "config": map[string]any{"targets": []map[string]string{{"url": backend.URL}},
		"access": map[string]any{"mode": "public"}, "rules": map[string]any{"mode": "block", "addresses": []string{"203.0.113.5"}}}})
	h := e.srv.RealIP(e.engine)
	if rec := e.send(h, browserReq{method: "GET", url: "https://app.example.com/", from: "10.0.0.1:99", header: map[string]string{"X-Forwarded-For": "203.0.113.5"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("a blocked visitor behind the proxy got %d", rec.Code)
	}
	if rec := e.send(h, browserReq{method: "GET", url: "https://app.example.com/", from: "10.0.0.1:99", header: map[string]string{"X-Forwarded-For": "203.0.113.6"}}); rec.Code != 200 {
		t.Fatalf("another visitor behind the proxy got %d", rec.Code)
	}
}

func TestShareLinks(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	e.enableSignIn()
	backend := identityBackend(t)
	id := e.privateRoute(admin, "app.example.com", backend.URL, nil)
	other := e.privateRoute(admin, "other.example.com", backend.URL, nil)
	_ = other
	rid := strconv.FormatInt(id, 10)

	if code, out := admin.post("/api/routes/"+rid+"/shares", map[string]any{"label": "", "hours": 24}); code != 400 || out["field"] != "label" {
		t.Fatalf("no label: %d %v", code, out)
	}
	if code, out := admin.post("/api/routes/"+rid+"/shares", map[string]any{"label": "x", "hours": 9999}); code != 400 || out["field"] != "hours" {
		t.Fatalf("too long: %d %v", code, out)
	}
	code, out := admin.post("/api/routes/"+rid+"/shares", map[string]any{"label": "Alex", "hours": 24, "password": "open sesame"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	link, _ := url.Parse(out["url"].(string))
	shareID := strconv.Itoa(int(out["share"].(map[string]any)["id"].(float64)))
	token := link.Query().Get("t")
	if link.Host != "app.example.com" || link.Path != "/.ryprox/share" || len(token) < 40 {
		t.Fatalf("link: %s", link)
	}
	_, list := admin.req("GET", "/api/routes/"+rid+"/shares", nil, nil)
	if raw, _ := json.Marshal(list); strings.Contains(string(raw), token) || strings.Contains(string(raw), "argon") || !strings.Contains(string(raw), `"hasPassword":true`) {
		t.Fatalf("list: %s", raw)
	}

	post := func(host, tok, password string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "https://"+host+"/.ryprox/share", strings.NewReader(url.Values{"t": {tok}, "password": {password}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = visitor
		rec := httptest.NewRecorder()
		e.engine.ServeHTTP(rec, req)
		return rec
	}
	// Opening the link shows a page and does nothing else, so link previews
	// in chat apps don't get in.
	page := e.site("GET", "app.example.com", "/.ryprox/share?t="+token, "", visitor)
	if page.Code != 200 || len(page.Result().Cookies()) != 0 || !strings.Contains(page.Body.String(), `name="password"`) {
		t.Fatalf("link page: %d cookies=%v", page.Code, page.Result().Cookies())
	}
	if rec := e.site("GET", "app.example.com", "/.ryprox/share?t="+strings.Repeat("x", 43), "", visitor); rec.Code != http.StatusGone {
		t.Fatalf("unknown token: %d", rec.Code)
	}
	if rec := post("app.example.com", token, "wrong"); rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	if rec := post("other.example.com", token, "open sesame"); rec.Code != http.StatusGone {
		t.Fatalf("the link opened a different site: %d", rec.Code)
	}
	ok := post("app.example.com", token, "open sesame")
	if ok.Code != http.StatusSeeOther || len(ok.Result().Cookies()) != 1 {
		t.Fatalf("open: %d %s", ok.Code, ok.Body.String())
	}
	ck := ok.Result().Cookies()[0]
	if ck.Name != "__Host-ryprox-share" || !ck.HttpOnly || !ck.Secure {
		t.Fatalf("cookie: %+v", ck)
	}
	cookie := ck.Name + "=" + ck.Value
	in := e.site("GET", "app.example.com", "/page", cookie, visitor)
	if in.Code != 200 || in.Body.String() != "user= cookie=" {
		// No username for the backend, and RyProx's cookie is not passed on.
		t.Fatalf("guest request: %d %q", in.Code, in.Body.String())
	}
	if rec := e.site("GET", "other.example.com", "/", cookie, visitor); rec.Code == 200 {
		t.Fatal("the guest cookie opened another site")
	}
	// A forged or altered cookie is worthless.
	p, mac, _ := strings.Cut(ck.Value, ".")
	for _, bad := range []string{p + "." + strings.Repeat("0", len(mac)), "e30." + mac, p} {
		if rec := e.site("GET", "app.example.com", "/", ck.Name+"="+bad, visitor); rec.Code == 200 {
			t.Fatalf("a forged cookie was accepted: %s", bad)
		}
	}
	// Making the route public, or a console, ends sharing; removing the link ends access.
	if code, _ := admin.req("DELETE", "/api/shares/"+shareID, nil, nil); code != 200 {
		t.Fatal("remove failed")
	}
	if rec := e.site("GET", "app.example.com", "/page", cookie, visitor); rec.Code == 200 {
		t.Fatal("the guest still gets in after the link was removed")
	}
	if rec := e.site("GET", "app.example.com", "/.ryprox/share?t="+token, "", visitor); rec.Code != http.StatusGone {
		t.Fatalf("removed link page: %d", rec.Code)
	}

	// An expired link stops working, even for someone already in.
	_, out = admin.post("/api/routes/"+rid+"/shares", map[string]any{"label": "Sam", "hours": 1})
	link, _ = url.Parse(out["url"].(string))
	ok = post("app.example.com", link.Query().Get("t"), "")
	cookie = ok.Result().Cookies()[0].Name + "=" + ok.Result().Cookies()[0].Value
	if rec := e.site("GET", "app.example.com", "/", cookie, visitor); rec.Code != 200 {
		t.Fatalf("second link: %d", rec.Code)
	}
	if err := e.srv.Store.SetShareExpiry(t.Context(), int64(out["share"].(map[string]any)["id"].(float64)), time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if rec := e.site("GET", "app.example.com", "/", cookie, visitor); rec.Code == 200 {
		t.Fatal("an expired link still lets its guest in")
	}

	code, out = admin.post("/api/routes", map[string]any{"hostname": "pub.example.com", "enabled": true, "config": map[string]any{"targets": []map[string]string{{"url": backend.URL}}, "access": map[string]any{"mode": "public"}}})
	if code, out := admin.post("/api/routes/"+strconv.Itoa(int(out["id"].(float64)))+"/shares", map[string]any{"label": "x", "hours": 1}); code != 400 {
		t.Fatalf("shared a public route: %d %v", code, out)
	}
	_ = code
}

func TestAlerts(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	var mu sync.Mutex
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.Header.Get("Title")+"|"+string(b))
		mu.Unlock()
	}))
	defer hook.Close()
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }
	waitFor := func(n int) {
		t.Helper()
		for range 100 {
			if count() >= n {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("expected %d alerts, got %v", n, got)
	}
	if code, out := admin.req("PUT", "/api/alerts", map[string]any{"webhook": "ftp://x", "format": "json"}, nil); code != 400 || out["field"] != "webhook" {
		t.Fatalf("bad webhook: %d %v", code, out)
	}
	if code, _ := admin.post("/api/alerts/test", map[string]any{}); code != 400 {
		t.Fatalf("test alert without a destination: %d", code)
	}
	save := func(format string, events map[string]bool, keep bool, hookURL string) {
		t.Helper()
		if code, out := admin.req("PUT", "/api/alerts", map[string]any{"webhook": hookURL, "keepWebhook": keep, "format": format, "events": events}, nil); code != 200 {
			t.Fatalf("save: %d %v", code, out)
		}
	}
	save("json", map[string]bool{"signin": true, "certs": true}, false, hook.URL+"/secret-path")
	_, view := admin.req("GET", "/api/alerts", nil, nil)
	raw, _ := e.srv.Store.GetJSONSetting(t.Context(), alertsKey)
	if shown, _ := json.Marshal(view); strings.Contains(string(shown), "secret-path") || strings.Contains(raw, "secret-path") || view["hasWebhook"] != true {
		t.Fatalf("the webhook address leaks: shown %s saved %s", shown, raw)
	}
	e.srv.alert(nil, alertSignIn, "", "Admin sign-in: admin", "from 203.0.113.9")
	waitFor(1)
	if !strings.Contains(got[0], `"event":"signin"`) || !strings.Contains(got[0], "203.0.113.9") {
		t.Fatalf("json alert: %s", got[0])
	}
	e.srv.alert(nil, alertLockout, "k", "t", "x") // switched off
	e.srv.alert(nil, alertCerts, "a.example.com", "Certificate problem", "x")
	e.srv.alert(nil, alertCerts, "a.example.com", "Certificate problem", "x") // repeat: quiet for a day
	e.srv.alert(nil, alertCerts, "b.example.com", "Certificate problem", "x")
	waitFor(3)
	time.Sleep(100 * time.Millisecond)
	if count() != 3 {
		t.Fatalf("expected 3 alerts (one repeat and one switched off), got %v", got)
	}
	// The saved webhook is kept when the box is left empty, and each chat
	// app gets the shape it expects.
	for format, want := range map[string]string{"discord": `{"content":"**Test alert**`, "slack": `{"text":"*Test alert*`, "ntfy": "Test alert|Alerts from RyProx"} {
		save(format, map[string]bool{}, true, "")
		n := count()
		if code, out := admin.post("/api/alerts/test", map[string]any{}); code != 200 {
			t.Fatalf("%s test: %d %v", format, code, out)
		}
		if last := got[n]; !strings.Contains(last, want) {
			t.Errorf("%s: %s", format, last)
		}
	}
	// No more than 30 an hour, whatever happens.
	save("json", map[string]bool{"signin": true}, true, "")
	before := count()
	for i := range 60 {
		e.srv.alert(nil, alertSignIn, "", "burst "+strconv.Itoa(i), "x")
	}
	time.Sleep(400 * time.Millisecond)
	if n := count() - before; n > maxAlertsPerHr || n == 0 {
		t.Fatalf("burst sent %d alerts", n)
	}
	save("json", map[string]bool{}, false, "")
	if _, view := admin.req("GET", "/api/alerts", nil, nil); view["hasWebhook"] != false {
		t.Fatal("the webhook was not removed")
	}
}

func TestUpdateNotice(t *testing.T) {
	for _, c := range []struct {
		latest, current string
		want            bool
	}{{"v0.2.1", "v0.2.0", true}, {"v0.10.0", "v0.9.9", true}, {"v1.0.0", "v0.99.99", true}, {"v0.2.0", "v0.2.0", false}, {"v0.1.9", "v0.2.0", false},
		{"v0.3.0", "dev", false}, {"junk", "v0.2.0", false}, {"v0.2.1-rc1", "v0.2.0", true}, {"", "v0.2.0", false}} {
		if got := newer(c.latest, c.current); got != c.want {
			t.Errorf("newer(%q, %q) = %v", c.latest, c.current, got)
		}
	}
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	asked := 0
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" || r.ContentLength > 0 {
			t.Errorf("the update check sent something about this server: %s", r.URL)
		}
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9"}`))
	}))
	defer gh.Close()
	e.srv.UpdateURL = gh.URL
	old := version.Version
	version.Version = "v0.2.0"
	defer func() { version.Version = old }()
	e.srv.checkUpdate(t.Context())
	if _, out := admin.req("GET", "/api/update", nil, nil); out["latest"] != "v9.9.9" || out["available"] != true || out["current"] != "v0.2.0" {
		t.Fatalf("update: %v", out)
	}
	n := asked
	if _, out := admin.req("PUT", "/api/update", map[string]bool{"off": true}, nil); out["available"] != false || out["off"] != true {
		t.Fatalf("after turning off: %v", out)
	}
	e.srv.checkUpdate(t.Context())
	if asked != n {
		t.Fatal("GitHub was asked although update checks are off")
	}
}

func TestSetupCheck(t *testing.T) {
	e := newEnv(t)
	admin := e.client()
	e.setup(admin)
	self := httptest.NewServer(e.srv.PingHandler(http.NotFoundHandler()))
	defer self.Close()
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>parked domain</html>")) }))
	defer elsewhere.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := strconv.Itoa(closed.Addr().(*net.TCPAddr).Port)
	_ = closed.Close()
	port := func(s *httptest.Server) string { _, p, _ := net.SplitHostPort(s.Listener.Addr().String()); return p }
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for name, c := range map[string]struct{ port, want string }{"this server": {port(self), "ok"}, "another server": {port(elsewhere), "bad"}, "nothing listening": {closedPort, "warn"}} {
		e.srv.HTTPPort, e.srv.HTTPSPort = c.port, closedPort
		if got := e.srv.probe(ctx, "127.0.0.1"); got.Level != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	admin.post("/api/routes", map[string]any{"hostname": "nothing-here.invalid", "enabled": true, "config": map[string]any{"targets": []map[string]string{{"url": "http://10.0.0.1"}}}})
	admin.post("/api/routes", map[string]any{"hostname": "*.wild.invalid", "enabled": true, "config": map[string]any{"targets": []map[string]string{{"url": "http://10.0.0.1"}}}})
	code, out := admin.req("GET", "/api/check", nil, nil)
	rows := out["rows"].([]any)
	if code != 200 || len(rows) != 1 || out["skipped"].(float64) != 1 {
		t.Fatalf("check: %d %v", code, out)
	}
	row := rows[0].(map[string]any)
	if row["host"] != "nothing-here.invalid" || row["dns"].(map[string]any)["level"] != "bad" || row["cert"].(map[string]any)["level"] == "ok" {
		t.Fatalf("row: %v", row)
	}
}
