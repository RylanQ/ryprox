// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rylanq/ryprox/internal/mail"
	"github.com/rylanq/ryprox/internal/store"
	"github.com/rylanq/ryprox/internal/version"
)

// ---------- proxies in front of RyProx (Cloudflare and the like) ----------

const proxiesKey = "proxies"

// Cloudflare's published ranges (https://www.cloudflare.com/ips/, unchanged
// since September 2023). Others can be added by hand in Settings.
var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

type proxyConfig struct {
	Cloudflare bool     `json:"cloudflare"`
	Ranges     []string `json:"ranges"`
}

func (s *Server) proxyConfig(ctx context.Context) proxyConfig {
	c := proxyConfig{Ranges: []string{}}
	if raw, err := s.Store.GetJSONSetting(ctx, proxiesKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	return c
}

// loadTrusted applies the saved list of proxies whose word about the
// visitor's address is believed.
func (s *Server) loadTrusted(ctx context.Context) {
	c := s.proxyConfig(ctx)
	list := c.Ranges
	if c.Cloudflare {
		list = append(append([]string{}, list...), cloudflareRanges...)
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, x := range list {
		if p, err := netip.ParsePrefix(x); err == nil {
			out = append(out, p)
		}
	}
	s.trusted.Store(&out)
}

func inAny(list []netip.Prefix, ip netip.Addr) bool {
	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// RealIP replaces the connecting address with the visitor's own when the
// connection comes from a trusted proxy. It reads X-Forwarded-For from the
// right, skipping trusted proxies; the first other address is the visitor.
// Connections from anywhere else are left alone, so the header can't be
// used to fake an address.
func (s *Server) RealIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tp := s.trusted.Load(); tp != nil && len(*tp) > 0 {
			if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && inAny(*tp, ap.Addr().Unmap()) {
				parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
				for i := len(parts) - 1; i >= 0; i-- {
					ip, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
					if err != nil {
						break
					}
					ip = ip.Unmap().WithZone("")
					if !inAny(*tp, ip) || i == 0 {
						r.RemoteAddr = netip.AddrPortFrom(ip, ap.Port()).String()
						break
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleGetProxies(w http.ResponseWriter, r *http.Request, _ *store.User, _ *store.Session) {
	writeJSON(w, http.StatusOK, map[string]any{"config": s.proxyConfig(r.Context()), "yourAddress": clientIP(r)})
}

func (s *Server) handlePutProxies(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in proxyConfig
	if !readJSON(w, r, &in) {
		return
	}
	out := proxyConfig{Cloudflare: in.Cloudflare, Ranges: []string{}}
	if len(in.Ranges) > 200 {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "too many entries (at most 200)", Field: "ranges"})
		return
	}
	for _, x := range in.Ranges {
		x = strings.TrimSpace(x)
		if x == "" {
			continue
		}
		p, err := netip.ParsePrefix(x)
		if err != nil {
			ip, err2 := netip.ParseAddr(x)
			if err2 != nil {
				writeJSON(w, http.StatusBadRequest, apiError{Error: fmt.Sprintf("%q is not an address or a range like 10.0.0.0/8", x), Field: "ranges"})
				return
			}
			p = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
		}
		// A range this wide would let most of the internet claim any address.
		if p.Bits() < 8 {
			writeJSON(w, http.StatusBadRequest, apiError{Error: fmt.Sprintf("%s is too wide; list only your proxy's own addresses", x), Field: "ranges"})
			return
		}
		out.Ranges = append(out.Ranges, p.Masked().String())
	}
	b, _ := json.Marshal(out)
	if err := s.Store.SetJSONSetting(r.Context(), proxiesKey, string(b)); err != nil {
		s.writeErr(w, err)
		return
	}
	s.loadTrusted(r.Context())
	s.audit(r, u.Username, "settings.proxies", fmt.Sprintf("cloudflare=%v, %d other", out.Cloudflare, len(out.Ranges)))
	writeJSON(w, http.StatusOK, map[string]any{"config": out})
}

// ---------- update notice ----------

const (
	updatesKey = "updates"
	// ReleaseURL is where the newest version number is looked up.
	ReleaseURL = "https://api.github.com/repos/RylanQ/ryprox/releases/latest"
)

type updateConfig struct {
	Off bool `json:"off"`
}

func (s *Server) updateConfig(ctx context.Context) updateConfig {
	var c updateConfig
	if raw, err := s.Store.GetJSONSetting(ctx, updatesKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	return c
}

// parseVersion reads "v1.2.3" (anything after a dash is ignored).
func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "-")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func newer(latest, current string) bool {
	l, ok1 := parseVersion(latest)
	c, ok2 := parseVersion(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := range l {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

// checkUpdate asks GitHub for the newest release's version number. Nothing
// about this server is sent.
func (s *Server) checkUpdate(ctx context.Context) {
	if s.updateConfig(ctx).Off {
		s.latest.Store(nil)
		return
	}
	target := s.UpdateURL
	if target == "" {
		target = ReleaseURL
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "RyProx")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Tag string `json:"tag_name"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out) != nil {
		return
	}
	if _, ok := parseVersion(out.Tag); !ok {
		return
	}
	s.latest.Store(&out.Tag)
	if newer(out.Tag, version.Version) {
		s.alert(r0, alertUpdate, out.Tag, "RyProx "+out.Tag+" is available",
			"This server runs "+version.Version+". Update by running the installer again.")
	}
}

func (s *Server) updateView(ctx context.Context) map[string]any {
	latest := ""
	if p := s.latest.Load(); p != nil {
		latest = *p
	}
	return map[string]any{"current": version.Version, "latest": latest, "available": newer(latest, version.Version), "off": s.updateConfig(ctx).Off}
}

func (s *Server) handleGetUpdate(w http.ResponseWriter, r *http.Request, _ *store.User, _ *store.Session) {
	writeJSON(w, http.StatusOK, s.updateView(r.Context()))
}

func (s *Server) handlePutUpdate(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in updateConfig
	if !readJSON(w, r, &in) {
		return
	}
	b, _ := json.Marshal(in)
	if err := s.Store.SetJSONSetting(r.Context(), updatesKey, string(b)); err != nil {
		s.writeErr(w, err)
		return
	}
	s.audit(r, u.Username, "settings.updates", map[bool]string{true: "off", false: "on"}[in.Off])
	s.checkUpdate(r.Context())
	writeJSON(w, http.StatusOK, s.updateView(r.Context()))
}

// ---------- alerts ----------

const (
	alertsKey       = "alerts"
	alertHookPurp   = "alert-webhook"
	alertDown       = "down"
	alertCerts      = "certs"
	alertSignIn     = "signin"
	alertLockout    = "lockout"
	alertUpdate     = "update"
	maxAlertsPerHr  = 30
	certWarnBefore  = 14 * 24 * time.Hour
	watchEvery      = 30 * time.Second
	certCheckEvery  = time.Hour
	updateCheckWait = 24 * time.Hour
)

// r0 marks an alert that doesn't come from a request.
var r0 *http.Request

type alertConfig struct {
	Email   string          `json:"email"`
	Webhook string          `json:"webhook,omitempty"`
	Format  string          `json:"format"` // discord, slack, ntfy, json
	Events  map[string]bool `json:"events"`
}

var alertKinds = []string{alertDown, alertCerts, alertSignIn, alertLockout, alertUpdate}

func (s *Server) alertConfig(ctx context.Context) (alertConfig, error) {
	c := alertConfig{Events: map[string]bool{}}
	raw, err := s.Store.GetJSONSetting(ctx, alertsKey)
	if err != nil || raw == "" {
		return c, err
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return c, err
	}
	if c.Webhook != "" {
		if c.Webhook, err = s.Box.Open(c.Webhook, alertHookPurp); err != nil {
			return c, fmt.Errorf("unlock the webhook address: %w", err)
		}
	}
	if c.Events == nil {
		c.Events = map[string]bool{}
	}
	return c, nil
}

func (s *Server) handleGetAlerts(w http.ResponseWriter, r *http.Request, _ *store.User, _ *store.Session) {
	c, err := s.alertConfig(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	mc, _ := s.mailConfig(r.Context())
	has := c.Webhook != ""
	c.Webhook = "" // it usually holds a secret; never sent back
	writeJSON(w, http.StatusOK, map[string]any{"config": c, "hasWebhook": has, "mailReady": mc.Enabled()})
}

func (s *Server) handlePutAlerts(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in struct {
		alertConfig
		KeepWebhook bool `json:"keepWebhook"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	c := alertConfig{Format: in.Format, Events: map[string]bool{}}
	for _, k := range alertKinds {
		c.Events[k] = in.Events[k]
	}
	if e := strings.TrimSpace(in.Email); e != "" {
		addr, err := mail.CleanAddress(e)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Field: "email"})
			return
		}
		c.Email = addr
	}
	old, err := s.alertConfig(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	c.Webhook = strings.TrimSpace(in.Webhook)
	if c.Webhook == "" && in.KeepWebhook {
		c.Webhook = old.Webhook
	}
	if c.Webhook != "" {
		p, err := url.Parse(c.Webhook)
		if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || len(c.Webhook) > 1000 {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "enter a webhook address that starts with https://", Field: "webhook"})
			return
		}
	}
	switch c.Format {
	case "discord", "slack", "ntfy", "json":
	default:
		c.Format = "json"
	}
	saved := c
	if saved.Webhook != "" {
		if saved.Webhook, err = s.Box.Seal(saved.Webhook, alertHookPurp); err != nil {
			s.writeErr(w, err)
			return
		}
	}
	b, _ := json.Marshal(saved)
	if err := s.Store.SetJSONSetting(r.Context(), alertsKey, string(b)); err != nil {
		s.writeErr(w, err)
		return
	}
	s.audit(r, u.Username, "settings.alerts", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTestAlert(w http.ResponseWriter, r *http.Request, _ *store.User, _ *store.Session) {
	c, err := s.alertConfig(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if c.Email == "" && c.Webhook == "" {
		writeError(w, http.StatusBadRequest, "save an email address or a webhook first")
		return
	}
	if errs := s.deliver(r.Context(), c, "test", "Test alert", "Alerts from RyProx are set up correctly."); len(errs) > 0 {
		writeError(w, http.StatusBadGateway, strings.Join(errs, "; "))
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// alert sends a notice if that kind is switched on. key makes repeats of
// the same thing (per route, per address) quiet for a while.
func (s *Server) alert(_ *http.Request, kind, key, title, text string) {
	if s.Follower != nil {
		return // the primary sends alerts
	}
	quiet := map[string]time.Duration{alertCerts: 24 * time.Hour, alertLockout: time.Hour, alertUpdate: 30 * 24 * time.Hour}[kind]
	now := time.Now()
	s.mu.Lock()
	if s.alertSeen == nil {
		s.alertSeen = map[string]time.Time{}
	}
	id := kind + "\x00" + key
	recent := s.alertTimes[:0]
	for _, t := range s.alertTimes {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	s.alertTimes = recent
	if (quiet > 0 && now.Sub(s.alertSeen[id]) < quiet) || len(recent) >= maxAlertsPerHr {
		s.mu.Unlock()
		return
	}
	s.alertSeen[id] = now
	s.alertTimes = append(s.alertTimes, now)
	s.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		c, err := s.alertConfig(ctx)
		if err != nil || !c.Events[kind] {
			return
		}
		for _, e := range s.deliver(ctx, c, kind, title, text) {
			s.Log.Warn("could not send an alert", "kind", kind, "err", e)
		}
	}()
}

func (s *Server) deliver(ctx context.Context, c alertConfig, kind, title, text string) []string {
	var errs []string
	if c.Email != "" {
		if mc, err := s.mailConfig(ctx); err == nil && mc.Enabled() {
			if err := mail.Send(ctx, mc, c.Email, "[RyProx] "+title, text+"\n"); err != nil {
				errs = append(errs, "email: "+err.Error())
			}
		} else {
			errs = append(errs, "email: no mail server is set up")
		}
	}
	if c.Webhook != "" {
		if err := postWebhook(ctx, c, kind, title, text); err != nil {
			errs = append(errs, "webhook: "+err.Error())
		}
	}
	return errs
}

func postWebhook(ctx context.Context, c alertConfig, kind, title, text string) error {
	var body []byte
	ctype := "application/json"
	switch c.Format {
	case "discord":
		body, _ = json.Marshal(map[string]string{"content": "**" + title + "**\n" + text})
	case "slack":
		body, _ = json.Marshal(map[string]string{"text": "*" + title + "*\n" + text})
	case "ntfy":
		body, ctype = []byte(text), "text/plain; charset=utf-8"
	default:
		body, _ = json.Marshal(map[string]string{"event": kind, "title": title, "text": text, "time": time.Now().UTC().Format(time.RFC3339)})
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Webhook, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address is not valid")
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "RyProx")
	if c.Format == "ntfy" {
		req.Header.Set("Title", title)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // the address is the webhook an admin saved in Settings
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err // the address holds a secret; keep it out of logs
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the webhook answered %d", resp.StatusCode)
	}
	return nil
}

// Watch runs until ctx ends: it notices services going down and coming
// back, certificate problems, and new versions.
func (s *Server) Watch(ctx context.Context) {
	t := time.NewTicker(watchEvery)
	defer t.Stop()
	state := map[int64]string{}
	var lastCerts, lastUpdate time.Time
	first := time.After(time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		case <-first:
			s.checkUpdate(ctx)
			lastUpdate = time.Now()
		case <-t.C:
		}
		s.watchHealth(ctx, state)
		if time.Since(lastCerts) >= certCheckEvery {
			lastCerts = time.Now()
			s.watchCerts(ctx)
		}
		if !lastUpdate.IsZero() && time.Since(lastUpdate) >= updateCheckWait {
			lastUpdate = time.Now()
			s.checkUpdate(ctx)
		}
	}
}

// watchHealth alerts when every service behind a route is down, and again
// when one is back.
func (s *Server) watchHealth(ctx context.Context, state map[int64]string) {
	routes, err := s.Store.ListRoutes(ctx)
	if err != nil {
		return
	}
	health := s.Engine.Health()
	live := map[int64]bool{}
	for _, rt := range routes {
		targets := health[rt.ID]
		if !rt.Enabled || len(targets) == 0 {
			continue
		}
		live[rt.ID] = true
		up, known := 0, 0
		var lastErr string
		for _, t := range targets {
			switch t.State {
			case "up":
				up++
				known++
			case "down":
				known++
				lastErr = t.LastError
			}
		}
		if known < len(targets) {
			continue // still being checked
		}
		now := "up"
		if up == 0 {
			now = "down"
		}
		was := state[rt.ID]
		state[rt.ID] = now
		switch {
		case now == "down" && was != "down":
			s.alert(r0, alertDown, rt.Hostname, rt.Hostname+" is down", "RyProx can't reach the service behind "+rt.Hostname+". "+lastErr)
		case now == "up" && was == "down":
			s.alert(r0, alertDown, rt.Hostname, rt.Hostname+" is back", "The service behind "+rt.Hostname+" is answering again.")
		}
	}
	for id := range state {
		if !live[id] {
			delete(state, id)
		}
	}
}

// watchCerts alerts about certificates that failed or are about to expire.
func (s *Server) watchCerts(ctx context.Context) {
	if s.Certs == nil {
		return
	}
	for _, h := range s.Engine.Hostnames() {
		if st := s.Certs.Status(h); st.State == "error" {
			s.alert(r0, alertCerts, h, "Certificate problem for "+h, "RyProx couldn't get an HTTPS certificate for "+h+". "+st.Error)
		}
	}
	list, err := s.Store.ListCertificates(ctx)
	if err != nil {
		return
	}
	for _, c := range list {
		names := strings.Join(c.Domains, ", ")
		switch {
		case c.CertPEM != "" && time.Until(c.NotAfter) < certWarnBefore:
			s.alert(r0, alertCerts, "own:"+strconv.FormatInt(c.ID, 10), "Certificate for "+names+" expires soon",
				"It expires on "+c.NotAfter.UTC().Format("2 January 2006")+". "+c.LastError)
		case c.LastError != "":
			s.alert(r0, alertCerts, "own:"+strconv.FormatInt(c.ID, 10), "Certificate problem for "+names, c.LastError)
		}
	}
}

// ---------- setup checker ----------

type checkItem struct {
	Level string `json:"level"` // ok, warn, bad, none
	Text  string `json:"text"`
}

type checkRow struct {
	Host    string    `json:"host"`
	What    string    `json:"what"`
	DNS     checkItem `json:"dns"`
	Reach   checkItem `json:"reach"`
	Cert    checkItem `json:"cert"`
	Service checkItem `json:"service"`
}

const pingPath = "/.ryprox/ping"

// pingValue is the same on every server that shares the secret key, so the
// check passes whichever of them DNS points at.
func (s *Server) pingValue() string { return "ryprox-" + s.Box.MAC("ping", "ryprox")[:32] }

// PingHandler answers the setup checker's probe on the public listeners.
func (s *Server) PingHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == pingPath && r.Method == http.MethodGet {
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, s.pingValue())
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) probe(ctx context.Context, host string) checkItem {
	client := &http.Client{Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		// Only the fixed ping value is compared, so the certificate doesn't
		// need to be valid yet for this check.
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}} //nolint:gosec // see above
	answered := false
	for _, base := range []string{"http://" + net.JoinHostPort(host, s.httpPort()), s.siteURL(host)} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+pingPath, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		_ = resp.Body.Close()
		if string(body) == s.pingValue() {
			return checkItem{"ok", "Reaches this server."}
		}
		answered = true
	}
	if answered {
		return checkItem{"bad", "Something else answers at this name. DNS may point at another server, or a proxy in front isn't passing requests on."}
	}
	return checkItem{"warn", "This server couldn't connect to itself through this name. On a home network that can be normal; otherwise check that ports 80 and 443 are open and forwarded here."}
}

func (s *Server) httpPort() string {
	if s.HTTPPort != "" {
		return s.HTTPPort
	}
	return "80"
}

func (s *Server) checkHost(ctx context.Context, host, what string, rt *store.Route) checkRow {
	row := checkRow{Host: host, What: what, Service: checkItem{"none", ""}}
	lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	addrs, err := net.DefaultResolver.LookupHost(lctx, host)
	cancel()
	if err != nil || len(addrs) == 0 {
		row.DNS = checkItem{"bad", "No DNS record found. Add an A record for this name that points at this server."}
		row.Reach = checkItem{"none", ""}
	} else {
		sort.Strings(addrs)
		if len(addrs) > 3 {
			addrs = append(addrs[:3], "…")
		}
		row.DNS = checkItem{"ok", "Points at " + strings.Join(addrs, ", ")}
		row.Reach = s.probe(ctx, host)
	}
	st := s.Certs.Status(host)
	switch st.State {
	case "valid":
		row.Cert = checkItem{"ok", "Valid until " + st.NotAfter.UTC().Format("2 January 2006") + "."}
		if st.Staging {
			row.Cert = checkItem{"warn", "A test certificate: browsers will warn. Switch to real certificates under Settings."}
		}
	case "pending":
		row.Cert = checkItem{"warn", "Not issued yet. It is requested when DNS points here."}
	case "off":
		row.Cert = checkItem{"warn", "HTTPS is off. Turn it on under Settings."}
	case "expired":
		row.Cert = checkItem{"bad", "Expired. Replace it on the Certificates page."}
	default:
		row.Cert = checkItem{"bad", strings.TrimSpace("No certificate. " + st.Error)}
	}
	if rt != nil && rt.Config.Kind == store.KindProxy {
		up, down := 0, 0
		var lastErr string
		for _, t := range s.Engine.Health()[rt.ID] {
			switch t.State {
			case "up":
				up++
			case "down":
				down++
				lastErr = t.LastError
			}
		}
		switch {
		case down == 0 && up > 0:
			row.Service = checkItem{"ok", "Answering."}
		case up > 0:
			row.Service = checkItem{"warn", fmt.Sprintf("%d of %d services are down. %s", down, up+down, lastErr)}
		case down > 0:
			row.Service = checkItem{"bad", "RyProx can't reach the service. " + lastErr}
		}
	}
	return row
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request, _ *store.User, _ *store.Session) {
	routes, err := s.Store.ListRoutes(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	type job struct {
		host, what string
		rt         *store.Route
	}
	var jobs []job
	st := s.Settings()
	if h := st.SignInHostname(); h != "" {
		jobs = append(jobs, job{h, "Sign-in page", nil})
	}
	if st.AdminHostname != "" && st.AdminHostname != st.SignInHostname() {
		jobs = append(jobs, job{st.AdminHostname, "Dashboard", nil})
	}
	skipped := 0
	for i := range routes {
		rt := &routes[i]
		if !rt.Enabled || rt.Config.IsPort() || strings.HasPrefix(rt.Hostname, "*") || len(jobs) >= 60 {
			skipped++
			continue
		}
		jobs = append(jobs, job{rt.Hostname, "Route", rt})
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	rows := make([]checkRow, len(jobs))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rows[i] = s.checkHost(ctx, j.host, j.what, j.rt)
		}()
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows, "skipped": skipped, "httpsOn": s.Certs.Enabled(), "signIn": st.SignInHostname() != ""})
}
