// SPDX-License-Identifier: AGPL-3.0-only

package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/rylanq/ryprox/internal/store"
)

func selfSigned(t *testing.T, notAfter time.Time, names ...string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func TestStoredCertificates(t *testing.T) {
	m := New(t.TempDir(), func(string) bool { return false }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.Configure(store.Settings{TLSMode: store.TLSModeOff})
	wc, wk := selfSigned(t, time.Now().Add(24*time.Hour), "*.example.com", "example.com")
	oc, ok := selfSigned(t, time.Now().Add(-time.Minute), "old.example.org")
	nc, nk := selfSigned(t, time.Now().Add(48*time.Hour), "old.example.org")
	m.SetStored([]Stored{{ID: 1, CertPEM: wc, KeyPEM: wk}, {ID: 2, CertPEM: oc, KeyPEM: ok}, {ID: 3, CertPEM: nc, KeyPEM: nk}, {ID: 4, CertPEM: "junk", KeyPEM: "junk"}})

	for host, want := range map[string]bool{"app.example.com": true, "example.com": true, "a.b.example.com": false, "example.org": false, "old.example.org": true, "": false} {
		cert, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
		if (err == nil) != want {
			t.Errorf("%q: served=%v, want %v (%v)", host, err == nil, want, err)
		}
		if host == "old.example.org" && time.Now().After(cert.Leaf.NotAfter) {
			t.Error("the expired certificate was preferred over the valid one")
		}
	}
	if st := m.Status("*.example.com"); st.State != "valid" || !st.Stored {
		t.Errorf("wildcard status: %+v", st)
	}
	if st := m.Status("*.other.net"); st.State != "missing" {
		t.Errorf("uncovered wildcard status: %+v", st)
	}
	if !m.Serves("app.example.com") || m.Serves("nothing.test") {
		t.Error("Serves is wrong while automatic HTTPS is off")
	}

	if _, err := ParsePair(wc, nk); err == nil || !strings.Contains(err.Error(), "doesn't belong") {
		t.Errorf("mismatched key: %v", err)
	}
	if _, err := ParsePair("hello", wk); err == nil {
		t.Error("junk certificate accepted")
	}
}

func TestDNSProviders(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.RequestURI()+" "+string(body))
		switch {
		case strings.HasPrefix(r.URL.Path, "/cf/zones") && r.Method == http.MethodGet:
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if r.URL.Query().Get("name") == "example.com" {
				_, _ = w.Write([]byte(`{"result":[{"id":"zone1"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"result":[]}`))
		case r.URL.Path == "/cf/zones/zone1/dns_records":
			_, _ = w.Write([]byte(`{"result":{"id":"rec9"}}`))
		case r.URL.Path == "/duck/update":
			if r.URL.Query().Get("token") == "good" {
				_, _ = w.Write([]byte("OK"))
			} else {
				_, _ = w.Write([]byte("KO"))
			}
		case r.URL.Path == "/update":
			if r.Header.Get("X-Api-User") != "u" || r.Header.Get("X-Api-Key") != "p" {
				w.WriteHeader(http.StatusUnauthorized)
			}
		}
	}))
	defer srv.Close()
	oldCF, oldDuck := cloudflareAPI, duckdnsAPI
	cloudflareAPI, duckdnsAPI = srv.URL+"/cf", srv.URL+"/duck"
	defer func() { cloudflareAPI, duckdnsAPI = oldCF, oldDuck }()
	ctx := context.Background()

	cf, err := newDNSProvider(DNSConfig{Provider: DNSCloudflare, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cf.present(ctx, "_acme-challenge.app.example.com", "VALUE"); err != nil {
		t.Fatal(err)
	}
	cf.cleanUp(ctx, "_acme-challenge.app.example.com", "VALUE")
	joined := strings.Join(calls, "\n")
	var rec map[string]any
	for _, c := range calls {
		if strings.HasPrefix(c, "POST /cf/zones/zone1/dns_records ") {
			_ = json.Unmarshal([]byte(strings.SplitN(c, " ", 3)[2]), &rec)
		}
	}
	if rec["type"] != "TXT" || rec["name"] != "_acme-challenge.app.example.com" || rec["content"] != `"VALUE"` {
		t.Errorf("cloudflare record: %v", rec)
	}
	if !strings.Contains(joined, "DELETE /cf/zones/zone1/dns_records/rec9") {
		t.Errorf("cloudflare record not removed:\n%s", joined)
	}
	bad, _ := newDNSProvider(DNSConfig{Provider: DNSCloudflare, Token: "wrong"})
	if err := bad.present(ctx, "_acme-challenge.example.com", "V"); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Errorf("bad cloudflare token: %v", err)
	}

	duck, _ := newDNSProvider(DNSConfig{Provider: DNSDuckDNS, Token: "good"})
	if err := duck.present(ctx, "_acme-challenge.myhome.duckdns.org", "V2"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(calls[len(calls)-1], "domains=myhome") || !strings.Contains(calls[len(calls)-1], "txt=V2") {
		t.Errorf("duckdns call: %s", calls[len(calls)-1])
	}
	if err := duck.present(ctx, "_acme-challenge.example.com", "V"); err == nil {
		t.Error("duckdns accepted a name outside duckdns.org")
	}
	badDuck, _ := newDNSProvider(DNSConfig{Provider: DNSDuckDNS, Token: "secret-bad"})
	if err := badDuck.present(ctx, "_acme-challenge.myhome.duckdns.org", "V"); err == nil || strings.Contains(err.Error(), "secret-bad") {
		t.Errorf("bad duckdns token: %v", err)
	}

	ad, _ := newDNSProvider(DNSConfig{Provider: DNSAcmeDNS, Server: srv.URL, Username: "u", Password: "p", Subdomain: "abc"})
	if err := ad.present(ctx, "_acme-challenge.example.com", "V3"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(calls[len(calls)-1], `"subdomain":"abc"`) || !strings.Contains(calls[len(calls)-1], `"txt":"V3"`) {
		t.Errorf("acme-dns call: %s", calls[len(calls)-1])
	}
	if _, err := newDNSProvider(DNSConfig{Provider: "nope"}); err == nil {
		t.Error("unknown provider accepted")
	}
}

func TestFailedCertificatesAreRetried(t *testing.T) {
	m := New(t.TempDir(), func(string) bool { return true }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.Configure(store.Settings{TLSMode: store.TLSModeOff})
	start := time.Now()
	m.recordError("app.example.com", context.DeadlineExceeded)
	m.recordError("app.example.com", context.DeadlineExceeded) // more failed visits don't reset the schedule
	if got := m.RetryFailed(start.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("retried too early: %v", got)
	}
	at := start.Add(2*time.Minute + time.Second)
	var gaps []time.Duration
	for range 6 {
		if got := m.RetryFailed(at); len(got) != 1 || got[0] != "app.example.com" {
			t.Fatalf("not retried at %v: %v", at.Sub(start), got)
		}
		if got := m.RetryFailed(at.Add(time.Minute)); len(got) != 0 {
			t.Fatalf("retried twice in a row: %v", got)
		}
		m.mu.RLock()
		gap := m.errs["app.example.com"].next.Sub(at)
		m.mu.RUnlock()
		gaps = append(gaps, gap)
		at = at.Add(gap)
	}
	// Delays grow and settle at an hour: at most five tries in the first hour.
	want := []time.Duration{5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, time.Hour, time.Hour}
	for i := range want {
		if gaps[i] != want[i] {
			t.Fatalf("delays: %v, want %v", gaps, want)
		}
	}
	m.clearError("app.example.com")
	if got := m.RetryFailed(at.Add(24 * time.Hour)); len(got) != 0 {
		t.Fatalf("retried after success: %v", got)
	}
	m.SetFollower(true)
	m.recordError("b.example.com", context.DeadlineExceeded)
	if got := m.RetryFailed(time.Now().Add(time.Hour)); len(got) != 0 {
		t.Fatalf("a follower asked for a certificate: %v", got)
	}

}

func TestRateLimitedCertificatesWait(t *testing.T) {
	m := New(t.TempDir(), func(string) bool { return true }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.Configure(store.Settings{TLSMode: store.TLSModeOff})
	limit := &acme.Error{StatusCode: 429, ProblemType: "urn:ietf:params:acme:error:rateLimited",
		Detail: "too many certificates (5) already issued for this exact set of identifiers", Header: http.Header{"Retry-After": {"7200"}}}
	m.recordError("a.example.com", fmt.Errorf("acme/autocert: %w", limit))
	m.recordError("b.example.com", &acme.Error{StatusCode: 429, ProblemType: "urn:ietf:params:acme:error:rateLimited"})
	m.recordError("c.example.com", &acme.Error{StatusCode: 403, ProblemType: "urn:ietf:params:acme:error:unauthorized"})
	now := time.Now()
	if got := m.RetryFailed(now.Add(30 * time.Minute)); len(got) != 1 || got[0] != "c.example.com" {
		t.Fatalf("after 30 minutes only the ordinary failure should be retried: %v", got)
	}
	if got := m.RetryFailed(now.Add(61*time.Minute + time.Second)); !slices.Contains(got, "b.example.com") || slices.Contains(got, "a.example.com") {
		t.Fatalf("without a stated wait, a rate-limited name waits an hour: %v", got)
	}
	if got := m.RetryFailed(now.Add(119 * time.Minute)); slices.Contains(got, "a.example.com") {
		t.Fatalf("retried before the time the certificate authority gave: %v", got)
	}
	if got := m.RetryFailed(now.Add(122 * time.Minute)); !slices.Contains(got, "a.example.com") {
		t.Fatalf("not retried after the stated wait: %v", got)
	}
}
