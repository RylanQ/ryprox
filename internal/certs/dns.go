// SPDX-License-Identifier: AGPL-3.0-only

package certs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// DNS provider names.
const (
	DNSCloudflare = "cloudflare"
	DNSDuckDNS    = "duckdns"
	DNSAcmeDNS    = "acmedns"
)

// DNSConfig says how to create the DNS record that proves a domain is yours.
type DNSConfig struct {
	Provider  string `json:"provider"`
	Token     string `json:"token"`     // cloudflare: API token; duckdns: account token
	Server    string `json:"server"`    // acmedns: server address, e.g. https://auth.acme-dns.io
	Username  string `json:"username"`  // acmedns
	Password  string `json:"password"`  // acmedns
	Subdomain string `json:"subdomain"` // acmedns
}

// Check reports the first problem with the settings.
func (d DNSConfig) Check() error {
	switch d.Provider {
	case DNSCloudflare, DNSDuckDNS:
		if strings.TrimSpace(d.Token) == "" {
			return errors.New("enter the API token")
		}
	case DNSAcmeDNS:
		u, err := url.Parse(d.Server)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("enter the acme-dns server address, like https://auth.acme-dns.io")
		}
		if d.Username == "" || d.Password == "" || d.Subdomain == "" {
			return errors.New("enter the acme-dns username, password and subdomain")
		}
	default:
		return errors.New("choose a DNS provider")
	}
	return nil
}

// Overridden by tests.
var (
	cloudflareAPI = "https://api.cloudflare.com/client/v4"
	duckdnsAPI    = "https://www.duckdns.org"
	// How long to wait for a new DNS record to become visible before asking
	// the certificate authority to check it anyway.
	propagationWait = 2 * time.Minute
	lookupTXT       = net.DefaultResolver.LookupTXT
)

func init() {
	if d, err := time.ParseDuration(os.Getenv("RYPROX_DNS_WAIT")); err == nil && d >= 0 {
		propagationWait = d
	}
}

var dnsClient = &http.Client{Timeout: 30 * time.Second}

// dnsProvider creates and removes the TXT record for one challenge.
type dnsProvider interface {
	present(ctx context.Context, fqdn, value string) error
	cleanUp(ctx context.Context, fqdn, value string)
}

func newDNSProvider(d DNSConfig) (dnsProvider, error) {
	if err := d.Check(); err != nil {
		return nil, err
	}
	switch d.Provider {
	case DNSCloudflare:
		return &cloudflare{token: strings.TrimSpace(d.Token), records: map[string][2]string{}}, nil
	case DNSDuckDNS:
		return &duckdns{token: strings.TrimSpace(d.Token)}, nil
	default:
		return &acmeDNS{cfg: d}, nil
	}
}

func apiCall(ctx context.Context, method, target string, headers map[string]string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := dnsClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err // the address may carry a token; leave it out of messages
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("the DNS provider answered %d: %s", resp.StatusCode, msg)
	}
	if s, ok := out.(*string); ok {
		*s = string(data)
		return nil
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// cloudflare uses an API token with the "Zone → DNS → Edit" permission.
type cloudflare struct {
	token   string
	records map[string][2]string // fqdn+value → zone ID, record ID
}

func (c *cloudflare) auth() map[string]string {
	return map[string]string{"Authorization": "Bearer " + c.token}
}

func (c *cloudflare) zoneFor(ctx context.Context, fqdn string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(fqdn, "."), ".")
	for i := 1; i < len(labels)-1; i++ {
		name := strings.Join(labels[i:], ".")
		var out struct {
			Result []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		if err := apiCall(ctx, http.MethodGet, cloudflareAPI+"/zones?name="+url.QueryEscape(name), c.auth(), nil, &out); err != nil {
			return "", err
		}
		if len(out.Result) > 0 {
			return out.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("the Cloudflare token can't see a zone for %s", strings.TrimPrefix(fqdn, "_acme-challenge."))
}

func (c *cloudflare) present(ctx context.Context, fqdn, value string) error {
	zone, err := c.zoneFor(ctx, fqdn)
	if err != nil {
		return err
	}
	var out struct {
		Result struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	body := map[string]any{"type": "TXT", "name": fqdn, "content": `"` + value + `"`, "ttl": 120}
	if err := apiCall(ctx, http.MethodPost, cloudflareAPI+"/zones/"+zone+"/dns_records", c.auth(), body, &out); err != nil {
		return err
	}
	c.records[fqdn+value] = [2]string{zone, out.Result.ID}
	return nil
}

func (c *cloudflare) cleanUp(ctx context.Context, fqdn, value string) {
	if r, ok := c.records[fqdn+value]; ok && r[1] != "" {
		_ = apiCall(ctx, http.MethodDelete, cloudflareAPI+"/zones/"+r[0]+"/dns_records/"+r[1], c.auth(), nil, nil)
	}
}

// duckdns sets the single TXT record a DuckDNS name has.
type duckdns struct{ token string }

func (d *duckdns) call(ctx context.Context, fqdn, value string, clearIt bool) error {
	name := strings.TrimSuffix(strings.TrimPrefix(fqdn, "_acme-challenge."), ".")
	if !strings.HasSuffix(name, ".duckdns.org") {
		return fmt.Errorf("%s is not a duckdns.org name", name)
	}
	labels := strings.Split(strings.TrimSuffix(name, ".duckdns.org"), ".")
	q := url.Values{"domains": {labels[len(labels)-1]}, "token": {d.token}, "txt": {value}}
	if clearIt {
		q.Set("clear", "true")
	}
	var out string
	if err := apiCall(ctx, http.MethodGet, duckdnsAPI+"/update?"+q.Encode(), nil, nil, &out); err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(out), "OK") {
		return errors.New("DuckDNS refused the update; check the token and the name")
	}
	return nil
}

func (d *duckdns) present(ctx context.Context, fqdn, value string) error {
	return d.call(ctx, fqdn, value, false)
}

func (d *duckdns) cleanUp(ctx context.Context, fqdn, value string) {
	_ = d.call(ctx, fqdn, value, true)
}

// acmeDNS talks to an acme-dns server. It works with any DNS host: the
// domain's _acme-challenge name is a CNAME to the acme-dns subdomain.
type acmeDNS struct{ cfg DNSConfig }

func (a *acmeDNS) present(ctx context.Context, _, value string) error {
	h := map[string]string{"X-Api-User": a.cfg.Username, "X-Api-Key": a.cfg.Password}
	body := map[string]string{"subdomain": a.cfg.Subdomain, "txt": value}
	return apiCall(ctx, http.MethodPost, strings.TrimSuffix(a.cfg.Server, "/")+"/update", h, body, nil)
}

func (a *acmeDNS) cleanUp(context.Context, string, string) {}

// waitTXT waits until the record is visible. It gives up quietly after
// propagationWait: the certificate authority makes the real check.
func waitTXT(ctx context.Context, fqdn, value string) {
	deadline := time.Now().Add(propagationWait)
	for time.Now().Before(deadline) {
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		txts, _ := lookupTXT(lctx, fqdn)
		cancel()
		for _, t := range txts {
			if t == value {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(4 * time.Second):
		}
	}
}

// Issued is a certificate obtained through a DNS challenge.
type Issued struct {
	CertPEM string
	KeyPEM  string
	Leaf    *x509.Certificate
}

// accountKey loads or creates the ACME account key used for DNS challenges.
func accountKey(dir string) (crypto.Signer, error) {
	path := filepath.Join(dir, "dns-account.key")
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // inside our certificate folder
		if b, _ := pem.Decode(data); b != nil {
			if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
				return k, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return key, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

// IssueDNS gets a certificate for domains (which may include wildcards like
// *.example.com) by proving control through DNS records.
func (c *Manager) IssueDNS(ctx context.Context, domains []string, cfg DNSConfig) (*Issued, error) {
	if c.isFollower() {
		return nil, errors.New("certificates are issued on the primary server")
	}
	prov, err := newDNSProvider(cfg)
	if err != nil {
		return nil, err
	}
	c.mu.RLock()
	sub, dirURL, httpClient := c.directoryLocked(c.settings)
	email := c.settings.ACMEEmail
	c.mu.RUnlock()
	key, err := accountKey(filepath.Join(c.dir, sub))
	if err != nil {
		return nil, fmt.Errorf("account key: %w", err)
	}
	cl := &acme.Client{Key: key, DirectoryURL: dirURL, UserAgent: "RyProx", HTTPClient: httpClient}
	acct := &acme.Account{}
	if email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	if _, err := cl.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("register with the certificate authority: %w", err)
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		return nil, fmt.Errorf("start the order: %w", err)
	}
	// One name at a time: example.com and *.example.com are proven with
	// different values at the same DNS name, and some providers hold only one.
	for _, u := range order.AuthzURLs {
		if err := c.authorizeDNS(ctx, cl, prov, u); err != nil {
			return nil, err
		}
	}
	if order, err = cl.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("the certificate authority did not accept the order: %w", err)
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains}, certKey)
	if err != nil {
		return nil, err
	}
	chain, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("fetch the certificate: %w", err)
	}
	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	kp, err := ParsePair(string(certPEM), string(keyPEM))
	if err != nil {
		return nil, err
	}
	return &Issued{CertPEM: string(certPEM), KeyPEM: string(keyPEM), Leaf: kp.Leaf}, nil
}

func (c *Manager) authorizeDNS(ctx context.Context, cl *acme.Client, prov dnsProvider, authzURL string) error {
	az, err := cl.GetAuthorization(ctx, authzURL)
	if err != nil {
		return err
	}
	if az.Status == acme.StatusValid {
		return nil
	}
	name := az.Identifier.Value
	var ch *acme.Challenge
	for _, x := range az.Challenges {
		if x.Type == "dns-01" {
			ch = x
		}
	}
	if ch == nil {
		return fmt.Errorf("the certificate authority offers no DNS challenge for %s", name)
	}
	value, err := cl.DNS01ChallengeRecord(ch.Token)
	if err != nil {
		return err
	}
	fqdn := "_acme-challenge." + name
	if err := prov.present(ctx, fqdn, value); err != nil {
		return fmt.Errorf("create the DNS record for %s: %w", name, err)
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		prov.cleanUp(cctx, fqdn, value)
	}()
	c.log.Info("waiting for the DNS record", "name", fqdn)
	waitTXT(ctx, fqdn, value)
	if _, err := cl.Accept(ctx, ch); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if _, err := cl.WaitAuthorization(ctx, az.URI); err != nil {
		return fmt.Errorf("the DNS check for %s failed: %w", name, err)
	}
	return nil
}
