// SPDX-License-Identifier: AGPL-3.0-only

// Package config validates and normalises everything an admin can enter,
// so that only safe, working configuration ever reaches the database.
package config

import (
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rylanq/ryprox/internal/store"
)

// FieldError points at the form field that is wrong.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Message }

func fieldErr(field, format string, a ...any) error {
	return &FieldError{Field: field, Message: fmt.Sprintf(format, a...)}
}

// Limits.
const (
	MaxTargets     = 20
	MaxHeaderRules = 50
)

// NormalizeHostname lower-cases and checks a hostname like "app.example.com".
// Ports, schemes, paths, IP addresses and wildcards are rejected.
func NormalizeHostname(field, h string) (string, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	switch {
	case h == "":
		return "", fieldErr(field, "enter a domain name, like app.example.com")
	case strings.Contains(h, "://"):
		return "", fieldErr(field, "enter just the domain, without http:// or https://")
	case strings.ContainsAny(h, "/?#"):
		return "", fieldErr(field, "enter just the domain, without a path")
	case strings.Contains(h, "*"):
		return "", fieldErr(field, "a wildcard can't be used here")
	case strings.Contains(h, ":"):
		return "", fieldErr(field, "enter the domain without a port")
	case net.ParseIP(h) != nil:
		return "", fieldErr(field, "enter a domain name, not an IP address")
	case len(h) > 253:
		return "", fieldErr(field, "domain is too long")
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return "", fieldErr(field, "%q is not a valid domain name", h)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fieldErr(field, "domain parts can't start or end with a hyphen")
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", fieldErr(field, "domain contains an invalid character %q (use punycode for international names)", c)
			}
		}
	}
	return h, nil
}

// A route's domain may also be a wildcard such as *.example.com,
// which matches every name one level below example.com.
// NormalizeRouteHostname checks a route's domain, which may be a wildcard.
func NormalizeRouteHostname(h string) (string, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	rest, wild := strings.CutPrefix(h, "*.")
	if !wild {
		return NormalizeHostname("hostname", h)
	}
	rest, err := NormalizeHostname("hostname", rest)
	if err != nil {
		return "", err
	}
	if strings.Count(rest, ".") < 1 {
		return "", fieldErr("hostname", "a wildcard needs a full domain after it, like *.example.com")
	}
	return "*." + rest, nil
}

// MaxRuleEntries caps the addresses and countries in one route's rules.
const MaxRuleEntries = 500

func normalizeRules(in store.IPRules) (store.IPRules, error) {
	out := store.IPRules{Mode: in.Mode, Addresses: []string{}, Countries: []string{}}
	switch in.Mode {
	case store.RulesOff:
		return out, nil
	case store.RulesAllow, store.RulesBlock:
	default:
		return out, fieldErr("rules.mode", "choose allow or block")
	}
	if len(in.Addresses)+len(in.Countries) > MaxRuleEntries {
		return out, fieldErr("rules.addresses", "too many entries (at most %d)", MaxRuleEntries)
	}
	seen := map[string]bool{}
	for _, a := range in.Addresses {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		var norm string
		if strings.Contains(a, "/") {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				return out, fieldErr("rules.addresses", "%q is not an address or a range like 10.0.0.0/8", a)
			}
			norm = p.Masked().String()
		} else {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				return out, fieldErr("rules.addresses", "%q is not an address or a range like 10.0.0.0/8", a)
			}
			norm = ip.Unmap().String()
		}
		if !seen[norm] {
			seen[norm] = true
			out.Addresses = append(out.Addresses, norm)
		}
	}
	for _, c := range in.Countries {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
			return out, fieldErr("rules.countries", "%q is not a two-letter country code like DE", c)
		}
		if !seen[c] {
			seen[c] = true
			out.Countries = append(out.Countries, c)
		}
	}
	if len(out.Addresses)+len(out.Countries) == 0 {
		if in.Mode == store.RulesAllow {
			return out, fieldErr("rules.addresses", "list at least one address or country, or nobody could connect")
		}
		out.Mode = store.RulesOff
	}
	return out, nil
}

// normalizePort checks a tcp or udp route. Its saved name comes from the
// kind and port, e.g. "tcp:25565".
func normalizePort(r *store.Route) error {
	c := &r.Config
	f := c.Forward
	if f.Port < 1 || f.Port > 65535 {
		return fieldErr("forward.port", "enter a port between 1 and 65535")
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(f.Address))
	if err != nil || host == "" {
		return fieldErr("forward.address", "enter the service's address and port, like 192.168.1.20:25565")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fieldErr("forward.address", "enter the service's address and port, like 192.168.1.20:25565")
	}
	if strings.ContainsAny(host, " /\\@?#") || len(host) > 253 {
		return fieldErr("forward.address", "enter the service's address and port, like 192.168.1.20:25565")
	}
	f.Address = net.JoinHostPort(strings.ToLower(host), port)
	if f.Site < 0 || (f.Site != 0 && c.Kind == store.KindUDP) {
		return fieldErr("forward.site", "UDP can't go through a site; only TCP can")
	}
	if c.Access.Mode != store.AccessPublic {
		// A raw port has nowhere to show a sign-in page. Saving one is an
		// explicit decision to open it, like making a route public.
		return fieldErr("access.mode", "a forwarded port can't ask people to sign in; confirm that it is open to everyone (limit it with address rules)")
	}
	if c.RateLimit.RequestsPerMinute < 0 || c.RateLimit.RequestsPerMinute > 1_000_000 {
		return fieldErr("rateLimit.requestsPerMinute", "enter a number between 0 (no limit) and 1000000")
	}
	if c.ExpiresAt != nil {
		t := c.ExpiresAt.UTC().Truncate(time.Second)
		c.ExpiresAt = &t
	}
	r.Hostname = store.PortKey(c.Kind, f.Port)
	*c = store.RouteConfig{Kind: c.Kind, Forward: f, Rules: c.Rules, RateLimit: c.RateLimit, ExpiresAt: c.ExpiresAt,
		Access: store.Access{Mode: store.AccessPublic, Users: []int64{}}, Targets: []store.Target{}, Paths: []store.PathRule{},
		RequestHeaders: []store.HeaderRule{}, ResponseHeaders: []store.HeaderRule{}}
	return nil
}

// NormalizeTargetURL checks a backend address like "http://10.0.0.5:8080".
func NormalizeTargetURL(field, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fieldErr(field, "enter the address of the service, like http://192.168.1.10:8080")
	}
	if !strings.Contains(raw, "://") {
		return "", fieldErr(field, "start the address with http:// or https://")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fieldErr(field, "not a valid address")
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return "", fieldErr(field, "address must start with http:// or https://")
	case u.Host == "" || u.Hostname() == "":
		return "", fieldErr(field, "address is missing a host")
	case u.User != nil:
		return "", fieldErr(field, "addresses with usernames or passwords are not allowed; use a header rule instead")
	case u.RawQuery != "" || u.Fragment != "":
		return "", fieldErr(field, "address can't contain ? or #")
	case u.RawPath != "" || strings.ContainsAny(u.Path, " \\") || strings.Contains(u.Path, "/../") || strings.HasSuffix(u.Path, "/.."):
		return "", fieldErr(field, "the path in this address isn't valid")
	}
	if p := u.Port(); p != "" {
		var n int
		if _, err := fmt.Sscanf(p, "%d", &n); err != nil || n < 1 || n > 65535 {
			return "", fieldErr(field, "port must be between 1 and 65535")
		}
	}
	u.Path = strings.TrimSuffix(u.Path, "/") // a base path like /app; requests are added after it
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}

// Headers that would break the HTTP protocol or bypass RyProx if changed.
var forbiddenHeaders = map[string]bool{
	"connection": true, "content-length": true, "transfer-encoding": true, "te": true,
	"trailer": true, "upgrade": true, "keep-alive": true, "proxy-connection": true,
	"host": true, "proxy-authorization": true, "proxy-authenticate": true,
}

func validHeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlnum && strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return true
}

func normalizeHeaderRules(field string, rules []store.HeaderRule) ([]store.HeaderRule, error) {
	if len(rules) > MaxHeaderRules {
		return nil, fieldErr(field, "at most %d header rules", MaxHeaderRules)
	}
	out := make([]store.HeaderRule, 0, len(rules))
	for i, r := range rules {
		f := fmt.Sprintf("%s.%d", field, i)
		r.Name = strings.TrimSpace(r.Name)
		if !validHeaderName(r.Name) {
			return nil, fieldErr(f, "%q is not a valid header name", r.Name)
		}
		if forbiddenHeaders[strings.ToLower(r.Name)] {
			return nil, fieldErr(f, "the %s header is managed by RyProx and can't be changed", r.Name)
		}
		switch r.Action {
		case "set":
			if strings.ContainsAny(r.Value, "\r\n\x00") || len(r.Value) > 4096 {
				return nil, fieldErr(f, "header value contains invalid characters or is too long")
			}
		case "remove":
			r.Value = ""
		default:
			return nil, fieldErr(f, "action must be set or remove")
		}
		out = append(out, r)
	}
	return out, nil
}

// NormalizeRoute validates a route in place and fills in defaults.
func NormalizeRoute(r *store.Route) error {
	c := &r.Config
	var err error
	if c.Rules, err = normalizeRules(c.Rules); err != nil {
		return err
	}
	if c.IsPort() {
		return normalizePort(r)
	}
	c.Forward = store.Forward{}
	h, err := NormalizeRouteHostname(r.Hostname)
	if err != nil {
		return err
	}
	r.Hostname = h

	switch c.Kind {
	case "", store.KindProxy:
		c.Kind = store.KindProxy
	case store.KindRedirect, store.KindSSH, store.KindRDP, store.KindVNC:
	default:
		return fieldErr("kind", "choose what this route does")
	}
	if c.ExpiresAt != nil {
		t := c.ExpiresAt.UTC().Truncate(time.Second)
		c.ExpiresAt = &t
	}
	if c.RateLimit.RequestsPerMinute < 0 || c.RateLimit.RequestsPerMinute > 1_000_000 {
		return fieldErr("rateLimit.requestsPerMinute", "enter a number between 0 (no limit) and 1000000")
	}
	switch {
	case c.IsRedirect():
		err = normalizeRedirect(r)
	case c.IsConsole():
		err = normalizeConsole(c)
	default:
		err = normalizeProxy(c)
	}
	if err != nil {
		return err
	}
	switch c.LoadBalancing {
	case "":
		c.LoadBalancing = "round_robin"
	case "round_robin", "failover":
	default:
		return fieldErr("loadBalancing", "choose round robin or failover")
	}
	if c.RequestHeaders, err = normalizeHeaderRules("requestHeaders", c.RequestHeaders); err != nil {
		return err
	}
	if c.ResponseHeaders, err = normalizeHeaderRules("responseHeaders", c.ResponseHeaders); err != nil {
		return err
	}
	switch c.Access.Mode {
	case "", store.AccessPrivate:
		c.Access.Mode = store.AccessPrivate
	case store.AccessPublic:
	default:
		return fieldErr("access.mode", "choose private or public")
	}
	if len(c.Access.Users) > 10000 {
		return fieldErr("access.users", "too many people")
	}
	seenUsers := map[int64]bool{}
	users := c.Access.Users[:0]
	for _, id := range c.Access.Users {
		if id > 0 && !seenUsers[id] {
			seenUsers[id] = true
			users = append(users, id)
		}
	}
	c.Access.Users = users
	if c.Access.Users == nil {
		c.Access.Users = []int64{}
	}
	hc := &c.HealthCheck
	if hc.Path == "" {
		hc.Path = "/"
	}
	if !strings.HasPrefix(hc.Path, "/") || strings.HasPrefix(hc.Path, "//") || strings.ContainsAny(hc.Path, " \r\n#") || len(hc.Path) > 512 {
		return fieldErr("healthCheck.path", "path must start with / (for example /health)")
	}
	if hc.IntervalSeconds == 0 {
		hc.IntervalSeconds = 15
	}
	if hc.IntervalSeconds < 5 || hc.IntervalSeconds > 3600 {
		return fieldErr("healthCheck.intervalSeconds", "interval must be between 5 and 3600 seconds")
	}
	return nil
}

func normalizeProxy(c *store.RouteConfig) error {
	var err error
	c.Redirect = store.Redirect{}
	if c.Targets, err = normalizeTargets("targets", c.Targets); err != nil {
		return err
	}
	if c.LandingPath != "" {
		if !validPath(c.LandingPath) || c.LandingPath == "/" {
			return fieldErr("landingPath", "enter a path on this site, like /page1")
		}
	}
	if len(c.Paths) > MaxPathRules {
		return fieldErr("paths", "at most %d path rules", MaxPathRules)
	}
	prefixes := map[string]bool{}
	for i := range c.Paths {
		p := &c.Paths[i]
		f := fmt.Sprintf("paths.%d", i)
		p.Prefix = strings.TrimSpace(p.Prefix)
		if p.Prefix != "/" {
			p.Prefix = strings.TrimSuffix(p.Prefix, "/")
		}
		if !validPath(p.Prefix) || strings.ContainsAny(p.Prefix, "?") || p.Prefix == "/" {
			return fieldErr(f+".prefix", "enter a path like /api")
		}
		if strings.HasPrefix(p.Prefix+"/", "/.ryprox/") {
			return fieldErr(f+".prefix", "/.ryprox is reserved for RyProx")
		}
		if prefixes[p.Prefix] {
			return fieldErr(f+".prefix", "this path is listed twice")
		}
		prefixes[p.Prefix] = true
		if p.Targets, err = normalizeTargets(f+".targets", p.Targets); err != nil {
			return err
		}
	}
	if c.Paths == nil {
		c.Paths = []store.PathRule{}
	}
	return nil
}

var defaultConsolePorts = map[string]string{store.KindSSH: "22", store.KindRDP: "3389", store.KindVNC: "5900"}

func normalizeConsole(c *store.RouteConfig) error {
	c.Targets, c.Paths, c.LandingPath, c.Redirect = []store.Target{}, []store.PathRule{}, "", store.Redirect{}
	c.HealthCheck.Enabled = false
	c.Websockets = true
	if c.Access.Mode == store.AccessPublic {
		return fieldErr("access.mode", "terminals and remote desktops are always private")
	}
	k := &c.Console
	k.Address = strings.TrimSpace(k.Address)
	host, port, err := net.SplitHostPort(k.Address)
	if err != nil {
		host, port = k.Address, defaultConsolePorts[c.Kind]
	}
	if host == "" || strings.ContainsAny(host, "/ @?#") || len(host) > 253 {
		return fieldErr("console.address", "enter the machine's address, like 192.168.1.20 or nas.lan:2222")
	}
	var n int
	if _, err := fmt.Sscanf(port, "%d", &n); err != nil || n < 1 || n > 65535 || fmt.Sprint(n) != port {
		return fieldErr("console.address", "port must be between 1 and 65535")
	}
	k.Address = net.JoinHostPort(strings.Trim(host, "[]"), port)
	k.Username = strings.TrimSpace(k.Username)
	if len(k.Username) > 100 || strings.ContainsAny(k.Username, "\r\n\x00") {
		return fieldErr("console.username", "that username isn't valid")
	}
	switch c.Kind {
	case store.KindSSH:
		if k.Auth == "" {
			k.Auth = store.ConsoleAuthKey
		}
		if k.Auth != store.ConsoleAuthKey && k.Auth != store.ConsoleAuthAsk {
			return fieldErr("console.auth", "choose RyProx's key or a password")
		}
		k.Password, k.Domain, k.Security, k.IgnoreCert = "", "", "", false
		k.HostKey = strings.TrimSpace(k.HostKey)
		if k.HostKey != "" && (!strings.HasPrefix(k.HostKey, "SHA256:") || len(k.HostKey) > 80 || strings.ContainsAny(k.HostKey, " \r\n")) {
			return fieldErr("console.hostKey", "enter the fingerprint as shown by ssh-keygen -lf, starting with SHA256:")
		}
	default:
		if k.Auth == "" {
			k.Auth = store.ConsoleAuthAsk
		}
		if k.Auth != store.ConsoleAuthAsk && k.Auth != store.ConsoleAuthStored {
			return fieldErr("console.auth", "choose to ask for the password or save it")
		}
		k.HostKey = ""
		if c.Kind == store.KindVNC {
			k.Domain, k.Security, k.IgnoreCert = "", "", false
		} else {
			switch k.Security {
			case "":
				k.Security = "any"
			case "any", "nla", "tls", "rdp":
			default:
				return fieldErr("console.security", "choose a security mode")
			}
			if len(k.Domain) > 100 || strings.ContainsAny(k.Domain, "\r\n\x00") {
				return fieldErr("console.domain", "that domain isn't valid")
			}
		}
	}
	return nil
}

// MaxPathRules is the most path rules a route may have.
const MaxPathRules = 50

func normalizeTargets(field string, ts []store.Target) ([]store.Target, error) {
	if len(ts) == 0 {
		return nil, fieldErr(field, "add at least one target")
	}
	if len(ts) > MaxTargets {
		return nil, fieldErr(field, "at most %d targets", MaxTargets)
	}
	seen := map[string]bool{}
	for i := range ts {
		f := fmt.Sprintf("%s.%d", field, i)
		u, err := NormalizeTargetURL(f, ts[i].URL)
		if err != nil {
			return nil, err
		}
		if seen[u] {
			return nil, fieldErr(f, "this target is listed twice")
		}
		seen[u] = true
		ts[i].URL = u
	}
	return ts, nil
}

// validPath accepts an absolute path on the same site: no scheme, no
// "//host", no backslashes or control characters, no dot segments.
func validPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || len(p) > 1024 {
		return false
	}
	if strings.ContainsAny(p, "\\ #\r\n\t\x00") {
		return false
	}
	path, _, _ := strings.Cut(p, "?")
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func normalizeRedirect(r *store.Route) error {
	c := &r.Config
	c.Targets, c.Paths, c.LandingPath = []store.Target{}, []store.PathRule{}, ""
	c.HealthCheck.Enabled = false
	rd := &c.Redirect
	rd.To = strings.TrimSpace(rd.To)
	u, err := url.Parse(rd.To)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || strings.ContainsAny(rd.To, " \r\n\x00\\") {
		return fieldErr("redirect.to", "enter the full address to send visitors to, like https://example.com")
	}
	if strings.EqualFold(u.Hostname(), r.Hostname) && (u.Path == "" || u.Path == "/") {
		return fieldErr("redirect.to", "this would send visitors back to the same address")
	}
	switch rd.Code {
	case 0:
		rd.Code = 301
	case 301, 302, 307, 308:
	default:
		return fieldErr("redirect.code", "choose permanent or temporary")
	}
	if rd.KeepPath {
		rd.To = strings.TrimSuffix(rd.To, "/")
	}
	return nil
}

// NormalizeSettings validates instance settings.
func NormalizeSettings(s *store.Settings) error {
	switch s.TLSMode {
	case store.TLSModeACME:
		s.ACMEEmail = strings.TrimSpace(s.ACMEEmail)
		if s.ACMEEmail == "" {
			return fieldErr("acmeEmail", "Let's Encrypt needs an email address for expiry warnings")
		}
		a, err := mail.ParseAddress(s.ACMEEmail)
		if err != nil || a.Address != s.ACMEEmail {
			return fieldErr("acmeEmail", "enter a valid email address")
		}
	case store.TLSModeOff:
	default:
		return fieldErr("tlsMode", "choose automatic HTTPS or HTTP only")
	}
	if s.AuthHostname != "" {
		if s.TLSMode != store.TLSModeACME {
			return fieldErr("authHostname", "a sign-in domain needs automatic HTTPS, so passwords are never sent unencrypted")
		}
		h, err := NormalizeHostname("authHostname", s.AuthHostname)
		if err != nil {
			return err
		}
		s.AuthHostname = h
	}
	if s.AdminHostname != "" {
		if s.TLSMode != store.TLSModeACME {
			return fieldErr("adminHostname", "the admin dashboard can only be put on a domain when automatic HTTPS is on, so your password is never sent unencrypted")
		}
		h, err := NormalizeHostname("adminHostname", s.AdminHostname)
		if err != nil {
			return err
		}
		s.AdminHostname = h
	}
	return nil
}

// CheckRoutes validates the whole route set, including rules that span
// routes (like RyProx's own domains not being used by a route).
func CheckRoutes(routes []store.Route, s store.Settings) error {
	for _, r := range routes {
		if s.AdminHostname != "" && r.Hostname == s.AdminHostname {
			return fieldErr("hostname", "%s is used for the RyProx dashboard", r.Hostname)
		}
		if s.AuthHostname != "" && r.Hostname == s.AuthHostname {
			return fieldErr("hostname", "%s is used for RyProx's sign-in page", r.Hostname)
		}
	}
	return nil
}
