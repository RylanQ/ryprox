// SPDX-License-Identifier: AGPL-3.0-only

package certs

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// Stored is a certificate kept in the database rather than fetched on
// demand: uploaded by an admin, or issued through a DNS challenge.
type Stored struct {
	ID      int64
	CertPEM string
	KeyPEM  string
}

type storedCert struct {
	id   int64
	cert *tls.Certificate
}

// ParsePair checks that a certificate chain and private key belong
// together and returns the certificate with its details filled in.
func ParsePair(certPEM, keyPEM string) (*tls.Certificate, error) {
	if !strings.Contains(certPEM, "BEGIN CERTIFICATE") {
		return nil, errors.New("the certificate must be in PEM format (it starts with -----BEGIN CERTIFICATE-----)")
	}
	if !strings.Contains(keyPEM, "PRIVATE KEY") {
		return nil, errors.New("the private key must be in PEM format (it starts with -----BEGIN PRIVATE KEY-----)")
	}
	if b, _ := pem.Decode([]byte(keyPEM)); b != nil && (strings.Contains(b.Type, "ENCRYPTED") || b.Headers["DEK-Info"] != "") {
		return nil, errors.New("the private key is protected by a password; remove the password first")
	}
	kp, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		if strings.Contains(err.Error(), "does not match") {
			return nil, errors.New("the private key doesn't belong to this certificate")
		}
		return nil, fmt.Errorf("could not read the certificate and key: %w", err)
	}
	if kp.Leaf == nil {
		if kp.Leaf, err = x509.ParseCertificate(kp.Certificate[0]); err != nil {
			return nil, err
		}
	}
	if len(kp.Leaf.DNSNames) == 0 {
		return nil, errors.New("the certificate doesn't list any domain names")
	}
	return &kp, nil
}

// CertNames returns the domain names a certificate covers, lower-cased.
func CertNames(leaf *x509.Certificate) []string {
	out := make([]string, 0, len(leaf.DNSNames))
	for _, n := range leaf.DNSNames {
		out = append(out, strings.ToLower(n))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// SetStored replaces the certificates served from the database. Entries
// that can't be read are skipped.
func (c *Manager) SetStored(list []Stored) {
	var out []storedCert
	for _, s := range list {
		kp, err := ParsePair(s.CertPEM, s.KeyPEM)
		if err != nil {
			c.log.Warn("skipping a stored certificate", "id", s.ID, "err", err)
			continue
		}
		out = append(out, storedCert{id: s.ID, cert: kp})
	}
	c.mu.Lock()
	c.stored = out
	c.mu.Unlock()
}

// storedFor returns the stored certificate covering host: one that is still
// valid if there is any, and among those the one that expires last.
func (c *Manager) storedFor(host string) *tls.Certificate {
	if host == "" {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now()
	var best *tls.Certificate
	for _, s := range c.stored {
		leaf := s.cert.Leaf
		if leaf.VerifyHostname(host) != nil {
			continue
		}
		switch {
		case best == nil:
			best = s.cert
		case now.After(best.Leaf.NotAfter) && now.Before(leaf.NotAfter):
			best = s.cert
		case now.Before(leaf.NotAfter) && leaf.NotAfter.After(best.Leaf.NotAfter):
			best = s.cert
		}
	}
	return best
}

// Covered reports whether a stored certificate covers host.
func (c *Manager) Covered(host string) bool { return c.storedFor(host) != nil }

// Serves reports whether HTTPS works for host: automatic HTTPS is on, or a
// stored certificate covers it.
func (c *Manager) Serves(host string) bool { return c.Enabled() || c.Covered(host) }

// onlyChallenge reports whether the connection is an ACME TLS-ALPN check
// rather than a visitor.
func onlyChallenge(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto
}
