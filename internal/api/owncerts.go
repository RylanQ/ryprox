// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rylanq/ryprox/internal/certs"
	"github.com/rylanq/ryprox/internal/config"
	"github.com/rylanq/ryprox/internal/store"
)

const (
	certKeyPurp = "certificate-key"
	certDNSPurp = "certificate-dns" //nolint:gosec // a label, not a credential
	renewBefore = 30 * 24 * time.Hour
	retryEvery  = 6 * time.Hour
	maxCertPEM  = 64 << 10
)

// loadStoredCerts hands the certificates kept in the database to the
// HTTPS listener.
func (s *Server) loadStoredCerts(ctx context.Context) {
	if s.Certs == nil {
		return
	}
	list, err := s.Store.ListCertificates(ctx)
	if err != nil {
		s.Log.Error("could not load certificates", "err", err)
		return
	}
	var out []certs.Stored
	for _, c := range list {
		if c.CertPEM == "" {
			continue
		}
		key, err := s.Box.Open(c.Key, certKeyPurp)
		if err != nil {
			s.Log.Error("could not unlock a certificate's key", "id", c.ID, "err", err)
			continue
		}
		out = append(out, certs.Stored{ID: c.ID, CertPEM: c.CertPEM, KeyPEM: key})
	}
	s.Certs.SetStored(out)
}

type ownCertView struct {
	store.Certificate
	State string `json:"state"` // valid, expired, pending, error
	Busy  bool   `json:"busy"`  // being issued right now
}

func (s *Server) handleListOwnCerts(w http.ResponseWriter, r *http.Request, _ *store.User, _ *store.Session) {
	list, err := s.Store.ListCertificates(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	out := make([]ownCertView, 0, len(list))
	s.mu.Lock()
	for _, c := range list {
		v := ownCertView{Certificate: c, Busy: s.issuing[c.ID]}
		switch {
		case c.CertPEM != "" && time.Now().After(c.NotAfter):
			v.State = "expired"
		case c.CertPEM != "":
			v.State = "valid"
		case c.LastError != "" && !v.Busy:
			v.State = "error"
		default:
			v.State = "pending"
		}
		out = append(out, v)
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"certificates": out, "staging": s.Settings().ACMEStaging})
}

func (s *Server) handleUploadCert(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Cert) > maxCertPEM || len(in.Key) > maxCertPEM {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "that is too large to be a certificate", Field: "cert"})
		return
	}
	kp, err := certs.ParsePair(in.Cert, in.Key)
	if err != nil {
		field := "cert"
		if strings.Contains(err.Error(), "private key") {
			field = "key"
		}
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Field: field})
		return
	}
	if time.Now().After(kp.Leaf.NotAfter) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "this certificate expired on " + kp.Leaf.NotAfter.Format("2 January 2006"), Field: "cert"})
		return
	}
	sealed, err := s.Box.Seal(in.Key, certKeyPurp)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	c := &store.Certificate{Source: store.CertUpload, Domains: certs.CertNames(kp.Leaf), CertPEM: in.Cert, Key: sealed,
		Issuer: kp.Leaf.Issuer.CommonName, NotAfter: kp.Leaf.NotAfter}
	if err := s.Store.CreateCertificate(r.Context(), c); err != nil {
		s.writeErr(w, err)
		return
	}
	s.loadStoredCerts(r.Context())
	s.audit(r, u.Username, "certificate.upload", strings.Join(c.Domains, ", "))
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) handleCreateDNSCert(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in struct {
		Domains []string        `json:"domains"`
		DNS     certs.DNSConfig `json:"dns"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	var domains []string
	seen := map[string]bool{}
	for _, d := range in.Domains {
		if strings.TrimSpace(d) == "" {
			continue
		}
		h, err := config.NormalizeRouteHostname(d)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: strings.TrimPrefix(err.Error(), "hostname: "), Field: "domains"})
			return
		}
		if !seen[h] {
			seen[h] = true
			domains = append(domains, h)
		}
	}
	if len(domains) == 0 || len(domains) > 20 {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "enter between 1 and 20 domains, like example.com and *.example.com", Field: "domains"})
		return
	}
	if err := in.DNS.Check(); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Field: "dns"})
		return
	}
	if s.Settings().ACMEEmail == "" {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "turn on automatic HTTPS under Settings first; the certificate authority needs your email address", Field: "domains"})
		return
	}
	raw, _ := json.Marshal(in.DNS) //nolint:gosec // sealed on the next line
	sealed, err := s.Box.Seal(string(raw), certDNSPurp)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	c := &store.Certificate{Source: store.CertDNS, Domains: domains, DNS: sealed, Provider: in.DNS.Provider}
	if err := s.Store.CreateCertificate(r.Context(), c); err != nil {
		s.writeErr(w, err)
		return
	}
	s.audit(r, u.Username, "certificate.request", strings.Join(domains, ", "))
	s.issueInBackground(c.ID)
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) handleRenewOwnCert(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	c, err := s.Store.GetCertificate(r.Context(), id)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if c.Source != store.CertDNS {
		writeError(w, http.StatusBadRequest, "an uploaded certificate can't be renewed here; upload the new one")
		return
	}
	s.audit(r, u.Username, "certificate.renew", strings.Join(c.Domains, ", "))
	s.issueInBackground(id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteOwnCert(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	c, err := s.Store.GetCertificate(r.Context(), id)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if err := s.Store.DeleteCertificate(r.Context(), id); err != nil {
		s.writeErr(w, err)
		return
	}
	s.loadStoredCerts(r.Context())
	s.audit(r, u.Username, "certificate.delete", strings.Join(c.Domains, ", "))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// issueInBackground gets (or renews) a DNS-challenge certificate. Only one
// attempt per certificate runs at a time.
func (s *Server) issueInBackground(id int64) {
	s.mu.Lock()
	if s.issuing == nil {
		s.issuing = map[int64]bool{}
		s.issueTried = map[int64]time.Time{}
	}
	if s.issuing[id] || s.Follower != nil || s.Certs == nil {
		s.mu.Unlock()
		return
	}
	s.issuing[id] = true
	s.issueTried[id] = time.Now()
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.issuing, id)
			s.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		if err := s.issue(ctx, id); err != nil {
			s.Log.Warn("could not get a certificate", "id", id, "err", err)
			_ = s.Store.SetCertificateError(ctx, id, err.Error())
		}
	}()
}

func (s *Server) issue(ctx context.Context, id int64) error {
	c, err := s.Store.GetCertificate(ctx, id)
	if err != nil {
		return err
	}
	raw, err := s.Box.Open(c.DNS, certDNSPurp)
	if err != nil {
		return fmt.Errorf("unlock the DNS settings: %w", err)
	}
	var dns certs.DNSConfig
	if err := json.Unmarshal([]byte(raw), &dns); err != nil {
		return err
	}
	got, err := s.Certs.IssueDNS(ctx, c.Domains, dns)
	if err != nil {
		return err
	}
	sealed, err := s.Box.Seal(got.KeyPEM, certKeyPurp)
	if err != nil {
		return err
	}
	if err := s.Store.SetCertificateIssued(ctx, id, got.CertPEM, sealed, got.Leaf.Issuer.CommonName, got.Leaf.NotAfter); err != nil {
		return err
	}
	s.loadStoredCerts(ctx)
	s.Log.Info("certificate ready", "domains", strings.Join(c.Domains, ", "), "expires", got.Leaf.NotAfter.Format(time.DateOnly))
	return nil
}

// renewCerts renews DNS-challenge certificates a month before they expire,
// and retries ones that failed.
func (s *Server) renewCerts(ctx context.Context) {
	if s.Follower != nil || s.Certs == nil {
		return
	}
	list, err := s.Store.ListCertificates(ctx)
	if err != nil {
		return
	}
	for _, c := range list {
		if c.Source != store.CertDNS || (c.CertPEM != "" && time.Until(c.NotAfter) > renewBefore) {
			continue
		}
		s.mu.Lock()
		tried := s.issueTried[c.ID]
		s.mu.Unlock()
		if time.Since(tried) >= retryEvery {
			s.issueInBackground(c.ID)
		}
	}
}
