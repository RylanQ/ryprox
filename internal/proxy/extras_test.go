// SPDX-License-Identifier: AGPL-3.0-only

package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rylanq/ryprox/internal/store"
)

func TestWildcardRoutes(t *testing.T) {
	wild := echo(t, "wild")
	exact := echo(t, "exact")
	e := newEngine(t, route(1, "*.example.com", wild.URL), route(2, "app.example.com", exact.URL))
	for host, want := range map[string]string{"app.example.com": "exact", "other.example.com": "wild", "x-1.example.com": "wild"} {
		if rec := do(t, e, host, "/", nil); rec.Code != 200 || field(rec.Body.String(), "name") != want {
			t.Errorf("%s: %d %s, want %s", host, rec.Code, rec.Body.String(), want)
		}
	}
	// A wildcard covers one level only, and never odd names.
	for _, host := range []string{"example.com", "a.b.example.com", "*.example.com", ".example.com", "a_b.example.com", "-a.example.com"} {
		if rec := do(t, e, host, "/", nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", host, rec.Code)
		}
	}
	if e.HasHost("other.example.com") || e.HasHost("*.example.com") || !e.HasHost("app.example.com") {
		t.Error("HasHost must only know names saved exactly, so certificates aren't requested for names under a wildcard")
	}
	if r, ok := e.Route("other.example.com"); !ok || r.Hostname != "other.example.com" || r.ID != 1 {
		t.Errorf("Route for a wildcard match: %+v %v", r, ok)
	}
	for _, h := range e.Hostnames() {
		if strings.HasPrefix(h, "*") {
			t.Errorf("Hostnames lists %s", h)
		}
	}
}

func TestIPRules(t *testing.T) {
	country := func(ip netip.Addr) string {
		if netip.MustParsePrefix("203.0.113.0/24").Contains(ip) {
			return "DE"
		}
		return ""
	}
	allow, err := newIPRules(store.IPRules{Mode: store.RulesAllow, Addresses: []string{"10.0.0.0/8", "2001:db8::1"}, Countries: []string{"DE"}})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := newIPRules(store.IPRules{Mode: store.RulesBlock, Addresses: []string{"192.0.2.7"}, Countries: []string{"DE"}})
	cases := []struct {
		addr         string
		allow, block bool
	}{
		{"10.1.2.3:555", true, true},
		{"[::ffff:10.1.2.3]:555", true, true}, // IPv4 arriving on an IPv6 socket
		{"[2001:db8::1]:80", true, true},
		{"[2001:db8::2]:80", false, true},
		{"203.0.113.50:1", true, false},
		{"192.0.2.7:1", false, false},
		{"192.0.2.8:1", false, true},
		{"garbage", false, true}, // unreadable: never matches a list
	}
	for _, c := range cases {
		if got := allow.allows(c.addr, country); got != c.allow {
			t.Errorf("allow list, %s: %v", c.addr, got)
		}
		if got := block.allows(c.addr, country); got != c.block {
			t.Errorf("block list, %s: %v", c.addr, got)
		}
	}
	// Without a country database an allow list by country lets nobody in.
	if allow.allows("203.0.113.50:1", nil) {
		t.Error("country matched without a database")
	}
	var none *ipRules
	if !none.allows("1.2.3.4:5", nil) {
		t.Error("no rules must allow everyone")
	}

	e := newEngine(t)
	r := route(1, "app.example.com", echo(t, "a").URL)
	r.Config.Rules = store.IPRules{Mode: store.RulesBlock, Addresses: []string{"203.0.113.7"}}
	if err := e.Apply([]store.Route{r}); err != nil {
		t.Fatal(err)
	}
	if rec := do(t, e, "app.example.com", "/", nil); rec.Code != http.StatusForbidden {
		t.Errorf("blocked address got %d", rec.Code)
	}
	v := e.Traffic.View(10)
	if v.Day.Requests != 1 || v.Day.Refused != 1 || len(v.Recent) != 1 || v.Recent[0].Status != 403 || v.Recent[0].Host != "app.example.com" {
		t.Errorf("traffic: %+v", v)
	}
}

func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func portRoute(id int64, kind string, port int, addr string) store.Route {
	return store.Route{ID: id, Hostname: store.PortKey(kind, port), Enabled: true,
		Config: store.RouteConfig{Kind: kind, Forward: store.Forward{Port: port, Address: addr}, Access: store.Access{Mode: store.AccessPublic}}}
}

func TestTCPForward(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				_, _ = c.Write([]byte("echo:" + string(buf[:n])))
			}()
		}
	}()
	port := freePort(t, "tcp")
	e := newEngine(t)
	talk := func() (string, error) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), 2*time.Second)
		if err != nil {
			return "", err
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write([]byte("hi"))
		out, err := io.ReadAll(c)
		return string(out), err
	}
	r := portRoute(7, store.KindTCP, port, backend.Addr().String())
	if err := e.Apply([]store.Route{r}); err != nil {
		t.Fatal(err)
	}
	if got, err := talk(); got != "echo:hi" {
		t.Fatalf("forwarded: %q %v", got, err)
	}
	// Address rules apply to ports too.
	r.Config.Rules = store.IPRules{Mode: store.RulesBlock, Addresses: []string{"127.0.0.1"}}
	if err := e.Apply([]store.Route{r}); err != nil {
		t.Fatal(err)
	}
	if got, _ := talk(); got != "" {
		t.Fatalf("a blocked address got through: %q", got)
	}
	// Bans apply as well.
	r.Config.Rules = store.IPRules{}
	e.SetBlocked(func(string) bool { return true })
	_ = e.Apply([]store.Route{r})
	if got, _ := talk(); got != "" {
		t.Fatalf("a banned address got through: %q", got)
	}
	e.SetBlocked(nil)
	// An expired route stops forwarding; removing the route closes the port.
	past := time.Now().Add(-time.Minute)
	r.Config.ExpiresAt = &past
	_ = e.Apply([]store.Route{r})
	if got, _ := talk(); got != "" {
		t.Fatalf("an expired port still forwards: %q", got)
	}
	_ = e.Apply(nil)
	if _, err := talk(); err == nil {
		t.Fatal("the port stayed open after its route was removed")
	}
	// A port that can't be opened is reported, not fatal.
	busy, _ := net.Listen("tcp", ":0")
	defer func() { _ = busy.Close() }()
	taken := portRoute(9, store.KindTCP, busy.Addr().(*net.TCPAddr).Port, backend.Addr().String())
	if err := e.Apply([]store.Route{taken}); err != nil {
		t.Fatal(err)
	}
	if msg := e.PortErrors()[9]; !strings.Contains(msg, "already used") {
		t.Errorf("port error: %q", msg)
	}
	found := false
	for _, h := range e.Traffic.View(50).Recent {
		found = found || (h.Method == "TCP" && h.Status == 200 && h.Bytes == int64(len("echo:hi")))
	}
	if !found {
		t.Errorf("the connection is missing from traffic: %+v", e.Traffic.View(50).Recent)
	}
}

func TestUDPForward(t *testing.T) {
	backend, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteTo([]byte("pong:"+string(buf[:n])), addr)
		}
	}()
	port := freePort(t, "udp")
	e := newEngine(t)
	if err := e.Apply([]store.Route{portRoute(3, store.KindUDP, port, backend.LocalAddr().String())}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	buf := make([]byte, 64)
	for _, msg := range []string{"one", "two"} {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write([]byte(msg))
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != "pong:"+msg {
			t.Fatalf("udp %s: %q %v", msg, buf[:n], err)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestRecorderKeepsStreamingInterfaces(t *testing.T) {
	e := newEngine(t)
	rec := e.Traffic.start(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/a?secret=1", nil), "h", 1)
	rec.Flush()
	_, _ = rec.Write([]byte("abc"))
	rec.done()
	v := e.Traffic.View(5)
	if len(v.Recent) != 1 || v.Recent[0].Path != "/a" || v.Recent[0].Bytes != 3 || v.Recent[0].Status != 200 {
		t.Errorf("recorded: %+v", v.Recent)
	}
}
