// SPDX-License-Identifier: AGPL-3.0-only

// Package certs gets and renews HTTPS certificates from Let's Encrypt
// automatically, for exactly the hostnames RyProx is configured to serve.
package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/rylanq/ryprox/internal/store"
)

// Let's Encrypt's test ("staging") directory. Certificates from it are not
// trusted by browsers, but it has much higher rate limits, so it's ideal
// for trying RyProx out.
const stagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"

// Manager wraps autocert so its settings can change while running.
type Manager struct {
	dir     string
	allowed func(host string) bool
	log     *slog.Logger

	// Optional custom ACME server (e.g. a private step-ca), set at startup.
	customURL    string
	customClient *http.Client

	mu       sync.RWMutex
	m        *autocert.Manager
	settings store.Settings
	cacheDir string
	errs     map[string]hostError
	pending  map[string]bool
	follower bool   // certificates come from the primary; never use ACME
	subdir   string // follower: the primary's certificate folder
	loaded   map[string]*tls.Certificate
	stored   []storedCert // uploaded or DNS-issued certificates, from the database
}

// followerCert serves a certificate synced from the primary, straight from
// autocert's cache files (host, or host+rsa for older RSA certificates).
func (c *Manager) followerCert(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
	if host == "" || strings.ContainsAny(host, "/\\") || strings.HasPrefix(host, ".") {
		return nil, errors.New("missing server name")
	}
	c.mu.RLock()
	cert, dir := c.loaded[host], c.cacheDir
	c.mu.RUnlock()
	if cert != nil && cert.Leaf != nil && time.Now().Before(cert.Leaf.NotAfter) {
		return cert, nil
	}
	for _, name := range []string{host, host + "+rsa"} {
		data, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // a host name inside our certificate folder
		if err != nil {
			continue
		}
		var keyPEM, certPEM []byte
		for rest := data; ; {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if strings.Contains(b.Type, "PRIVATE KEY") {
				keyPEM = pem.EncodeToMemory(b)
			} else {
				certPEM = append(certPEM, pem.EncodeToMemory(b)...)
			}
		}
		kp, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			continue
		}
		c.mu.Lock()
		if c.loaded == nil {
			c.loaded = map[string]*tls.Certificate{}
		}
		c.loaded[host] = &kp
		c.mu.Unlock()
		return &kp, nil
	}
	return nil, fmt.Errorf("no certificate for %q has been copied from the primary yet", host)
}

// CacheSubdir is the folder (under the certificate directory) in use.
func (c *Manager) CacheSubdir() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cacheDir == "" {
		return ""
	}
	return filepath.Base(c.cacheDir)
}

// UseSubdir makes a follower read certificates from the primary's folder.
func (c *Manager) UseSubdir(sub string) {
	if sub == "" || strings.ContainsAny(sub, "/\\.") {
		return
	}
	c.mu.Lock()
	changed := c.subdir != sub
	c.subdir = sub
	c.mu.Unlock()
	if changed {
		c.Reload()
	}
}

// SetFollower makes the manager serve only certificates synced from the
// primary server.
func (c *Manager) SetFollower(on bool) {
	c.mu.Lock()
	c.follower = on
	c.mu.Unlock()
}

// Reload forgets certificates held in memory, so newly synced files are used.
func (c *Manager) Reload() {
	c.mu.Lock()
	c.m = nil
	c.loaded = nil
	s := c.settings
	c.mu.Unlock()
	c.Configure(s)
}

type hostError struct {
	msg   string
	at    time.Time
	tries int       // background retries so far
	next  time.Time // when to try again
}

// retryDelays space out background retries after a failed request. Let's
// Encrypt allows five failed checks per name an hour, so they stay under it.
var retryDelays = []time.Duration{2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour}

// New returns a manager storing certificates under dir. allowed decides
// which hostnames may get certificates; anything else is refused, so
// strangers can't make RyProx request certificates for random names.
func New(dir string, allowed func(host string) bool, log *slog.Logger) *Manager {
	return &Manager{dir: dir, allowed: allowed, log: log, errs: map[string]hostError{}, pending: map[string]bool{}}
}

// UseCustomServer makes RyProx get certificates from a different ACME
// server instead of Let's Encrypt. caFile, if set, is a PEM file of extra
// root certificates to trust when talking to that server.
func (c *Manager) UseCustomServer(directoryURL, caFile string) error {
	client := &http.Client{Timeout: 30 * time.Second}
	if caFile != "" {
		pemData, err := os.ReadFile(caFile) //nolint:gosec // path comes from the operator's own flag
		if err != nil {
			return fmt.Errorf("read ACME CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return errors.New("ACME CA file contains no certificates")
		}
		client.Transport = &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.customURL, c.customClient = directoryURL, client
	c.m = nil // rebuilt on next Configure
	return nil
}

// Configure applies new settings. It is cheap to call when nothing changed.
func (c *Manager) Configure(s store.Settings) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m != nil && c.settings.TLSMode == s.TLSMode && c.settings.ACMEEmail == s.ACMEEmail && c.settings.ACMEStaging == s.ACMEStaging {
		c.settings = s
		return
	}
	c.settings = s
	c.errs = map[string]hostError{}
	if s.TLSMode != store.TLSModeACME {
		c.m = nil
		return
	}
	sub, dirURL, httpClient := c.directoryLocked(s)
	if c.follower && c.subdir != "" {
		sub = c.subdir
	}
	c.cacheDir = filepath.Join(c.dir, sub)
	c.m = &autocert.Manager{
		Prompt: autocert.AcceptTOS,
		Email:  s.ACMEEmail,
		Cache:  autocert.DirCache(c.cacheDir),
		HostPolicy: func(_ context.Context, host string) error {
			if c.follower {
				return errors.New("this server mirrors the primary, which gets its certificates")
			}
			if c.allowed(host) {
				return nil
			}
			return fmt.Errorf("RyProx is not configured to serve %q", host)
		},
		Client: &acme.Client{DirectoryURL: dirURL, UserAgent: "RyProx", HTTPClient: httpClient},
	}
	// autocert only offers the port-80 (HTTP-01) challenge once its HTTP
	// handler exists. Create it now so both port 80 and port 443 challenges
	// work from the very first certificate.
	_ = c.m.HTTPHandler(nil)
}

// directoryLocked picks the ACME server and the folder its certificates and
// account live in. The caller holds c.mu.
func (c *Manager) directoryLocked(s store.Settings) (sub, dirURL string, httpClient *http.Client) {
	switch {
	case c.customURL != "":
		return "custom", c.customURL, c.customClient
	case s.ACMEStaging:
		// Keep test certificates apart so they're never served in production.
		return "letsencrypt-staging", stagingURL, nil
	}
	return "letsencrypt", acme.LetsEncryptURL, nil
}

func (c *Manager) current() *autocert.Manager {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.m
}

func (c *Manager) isFollower() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.follower
}

// Enabled reports whether automatic HTTPS is on.
func (c *Manager) Enabled() bool { return c.current() != nil }

// GetCertificate is used by the HTTPS listener.
func (c *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
	if !onlyChallenge(hello) {
		if cert := c.storedFor(host); cert != nil {
			return cert, nil
		}
	}
	m := c.current()
	if m == nil {
		return nil, errors.New("HTTPS is turned off")
	}
	if strings.HasPrefix(host, "*") {
		return nil, errors.New("not a host name")
	}
	var cert *tls.Certificate
	var err error
	if c.isFollower() {
		cert, err = c.followerCert(hello)
	} else {
		cert, err = m.GetCertificate(hello)
	}
	if err != nil && hello.ServerName != "" && c.allowed(hello.ServerName) {
		c.recordError(hello.ServerName, err)
	} else if err == nil {
		c.clearError(hello.ServerName)
	}
	return cert, err
}

// TLSConfig returns the configuration for the HTTPS listener.
func (c *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: c.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
	}
}

// HTTPHandler answers Let's Encrypt's HTTP challenges and passes
// everything else to fallback.
func (c *Manager) HTTPHandler(fallback http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m := c.current(); m != nil {
			m.HTTPHandler(fallback).ServeHTTP(w, r)
			return
		}
		fallback.ServeHTTP(w, r)
	})
}

func (c *Manager) recordError(host string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	he := c.errs[host]
	if he.next.IsZero() {
		he.next = time.Now().Add(retryDelays[0])
	}
	// When the certificate authority says "too many requests", asking again
	// sooner than it allows only adds to the count.
	if wait, limited := rateLimited(err); limited && time.Now().Add(wait).After(he.next) {
		he.next = time.Now().Add(wait)
	}
	he.msg, he.at = err.Error(), time.Now()
	c.errs[host] = he
}

func (c *Manager) clearError(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.errs, host)
}

// rateLimited reports whether err is the certificate authority refusing
// because of a rate limit, and how long to wait: what it asked for, or an
// hour if it didn't say.
func rateLimited(err error) (time.Duration, bool) {
	var ae *acme.Error
	if !errors.As(err, &ae) || !strings.HasSuffix(ae.ProblemType, ":rateLimited") {
		return 0, false
	}
	if d, ok := acme.RateLimit(ae); ok && d > 0 {
		return min(d+time.Minute, 7*24*time.Hour), true
	}
	return time.Hour, true
}

// RetryFailed asks again for certificates that failed, each after a growing
// delay, so a failure at startup heals without anyone having to open the
// site. It returns the hosts it retried.
func (c *Manager) RetryFailed(now time.Time) []string {
	if c.isFollower() {
		return nil
	}
	var due []string
	c.mu.Lock()
	for host, he := range c.errs {
		if c.pending[host] || now.Before(he.next) {
			continue
		}
		he.tries++
		he.next = now.Add(retryDelays[min(he.tries, len(retryDelays)-1)])
		// The next failure pushes this back further if it is a rate limit.
		c.errs[host] = he
		due = append(due, host)
	}
	c.mu.Unlock()
	for _, host := range due {
		c.Obtain(host)
	}
	return due
}

// RetryLoop runs RetryFailed until ctx ends.
func (c *Manager) RetryLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			c.RetryFailed(now)
		}
	}
}

// Obtain requests a certificate for host in the background, so it's ready
// before the first visitor arrives.
func (c *Manager) Obtain(host string) {
	if !c.Enabled() || !c.allowed(host) || strings.HasPrefix(host, "*") || c.Covered(host) {
		return
	}
	c.mu.Lock()
	if c.pending[host] {
		c.mu.Unlock()
		return
	}
	c.pending[host] = true
	c.mu.Unlock()
	go func() {
		defer func() {
			c.mu.Lock()
			delete(c.pending, host)
			c.mu.Unlock()
		}()
		hello := &tls.ClientHelloInfo{
			ServerName:        host,
			SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
			SupportedCurves:   []tls.CurveID{tls.CurveP256},
			CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		}
		if _, err := c.GetCertificate(hello); err != nil {
			c.log.Warn("could not get certificate", "host", host, "err", err)
		} else {
			c.log.Info("certificate ready", "host", host)
		}
	}()
}

// Status describes a hostname's certificate for the UI.
type Status struct {
	Host      string    `json:"host"`
	State     string    `json:"state"`  // "valid", "pending", "error", "off", "expired", "missing"
	Stored    bool      `json:"stored"` // served from the Certificates page rather than fetched automatically
	Issuer    string    `json:"issuer,omitempty"`
	NotAfter  time.Time `json:"notAfter,omitzero"`
	Staging   bool      `json:"staging"`
	Error     string    `json:"error,omitempty"`
	ErrorTime time.Time `json:"errorTime,omitzero"`
}

// Status reports the certificate state for host.
func (c *Manager) Status(host string) Status {
	c.mu.RLock()
	m, dir, staging := c.m, c.cacheDir, c.settings.ACMEStaging
	he, hasErr := c.errs[host]
	pending := c.pending[host]
	c.mu.RUnlock()

	st := Status{Host: host, Staging: staging}
	// A wildcard route is covered when a certificate names it exactly.
	probe := strings.Replace(host, "*", "x", 1)
	if cert := c.storedFor(probe); cert != nil {
		st.State, st.Stored, st.Staging = "valid", true, false
		st.Issuer, st.NotAfter = cert.Leaf.Issuer.CommonName, cert.Leaf.NotAfter
		if time.Now().After(cert.Leaf.NotAfter) {
			st.State = "expired"
		}
		return st
	}
	if strings.HasPrefix(host, "*") {
		st.State, st.Staging = "missing", false
		return st
	}
	if m == nil {
		st.State = "off"
		return st
	}
	if leaf := readLeaf(filepath.Join(dir, host)); leaf != nil {
		st.State = "valid"
		st.Issuer = leaf.Issuer.CommonName
		st.NotAfter = leaf.NotAfter
		if time.Now().After(leaf.NotAfter) {
			st.State = "expired"
		}
	} else {
		st.State = "pending"
	}
	if hasErr && !pending {
		st.Error, st.ErrorTime = he.msg, he.at
		if st.State != "valid" {
			st.State = "error"
		}
	}
	return st
}

// readLeaf reads autocert's cache file (private key followed by the
// certificate chain) and returns the first certificate.
func readLeaf(path string) *x509.Certificate {
	data, err := os.ReadFile(path) //nolint:gosec // path is built from a validated hostname
	if err != nil {
		return nil
	}
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil
		}
		if b.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil
			}
			return cert
		}
	}
}
