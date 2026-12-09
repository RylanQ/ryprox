// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/rylanq/ryprox/internal/auth"
	"github.com/rylanq/ryprox/internal/backup"
	"github.com/rylanq/ryprox/internal/geo"
	"github.com/rylanq/ryprox/internal/mail"
	"github.com/rylanq/ryprox/internal/proxy"
	"github.com/rylanq/ryprox/internal/store"
)

const (
	geoKey       = "geo"
	mailKey      = "mail"
	mailPassPurp = "mail-password" //nolint:gosec // a label, not a credential
)

// Country database.

type geoConfig struct {
	URL string `json:"url"`
}

func (s *Server) geoConfig(ctx context.Context) geoConfig {
	var c geoConfig
	if raw, err := s.Store.GetJSONSetting(ctx, geoKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	return c
}

// startGeo applies the saved download address.
func (s *Server) startGeo(ctx context.Context) {
	if s.Geo != nil {
		s.Geo.Configure(s.geoConfig(ctx).URL)
	}
}

func (s *Server) handleGetGeo(w http.ResponseWriter, r *http.Request, _ *store.User, _ *store.Session) {
	var st geo.Status
	if s.Geo != nil {
		st = s.Geo.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": s.geoConfig(r.Context()).URL, "status": st, "dbip": geo.DBIPURL})
}

func (s *Server) handlePutGeo(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in geoConfig
	if !readJSON(w, r, &in) {
		return
	}
	in.URL = strings.TrimSpace(in.URL)
	if err := geo.CheckURL(in.URL); err != nil || len(in.URL) > 1000 {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "enter a download address that starts with https://", Field: "url"})
		return
	}
	b, _ := json.Marshal(in)
	if err := s.Store.SetJSONSetting(r.Context(), geoKey, string(b)); err != nil {
		s.writeErr(w, err)
		return
	}
	what := "off"
	if in.URL != "" {
		what = "on"
	}
	s.audit(r, u.Username, "settings.countries", what)
	if s.Geo != nil {
		s.Geo.Configure("") // start afresh, so a changed address is fetched now
		s.Geo.Configure(in.URL)
		if in.URL != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
			defer cancel()
			if err := s.Geo.Refresh(ctx); err != nil {
				writeJSON(w, http.StatusBadGateway, apiError{Error: "Saved, but the download failed: " + err.Error(), Field: "url"})
				return
			}
		}
	}
	s.handleGetGeo(w, r, u, nil)
}

// Email.

func (s *Server) mailConfig(ctx context.Context) (mail.Config, error) {
	var c mail.Config
	raw, err := s.Store.GetJSONSetting(ctx, mailKey)
	if err != nil || raw == "" {
		return c, err
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return c, err
	}
	if c.Password != "" {
		if c.Password, err = s.Box.Open(c.Password, mailPassPurp); err != nil {
			return c, fmt.Errorf("unlock the mail password: %w", err)
		}
	}
	return c, nil
}

func (s *Server) handleGetMail(w http.ResponseWriter, r *http.Request, _ *store.User, _ *store.Session) {
	c, err := s.mailConfig(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	hasPassword := c.Password != ""
	c.Password = ""
	writeJSON(w, http.StatusOK, map[string]any{"config": c, "hasPassword": hasPassword, "canLink": s.inviteBase() != ""})
}

func (s *Server) handlePutMail(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in mail.Config
	if !readJSON(w, r, &in) {
		return
	}
	if field, err := in.Normalize(); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Field: field})
		return
	}
	old, err := s.mailConfig(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	// An empty password keeps the saved one, but only for the same server
	// and account: it must never be sent somewhere new.
	if in.Password == "" && in.Username != "" && old.Host == in.Host && old.Username == in.Username {
		in.Password = old.Password
	}
	if in.Username == "" {
		in.Password = ""
	}
	saved := in
	if saved.Password != "" {
		if saved.Password, err = s.Box.Seal(saved.Password, mailPassPurp); err != nil {
			s.writeErr(w, err)
			return
		}
	}
	b, _ := json.Marshal(saved) //nolint:gosec // the password is sealed above
	if err := s.Store.SetJSONSetting(r.Context(), mailKey, string(b)); err != nil {
		s.writeErr(w, err)
		return
	}
	what := "off"
	if in.Enabled() {
		what = in.Host
	}
	s.audit(r, u.Username, "settings.mail", what)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// mailLimit keeps a stolen admin session from turning RyProx into a spam
// relay: at most 30 messages an hour.
func (s *Server) mailLimit(w http.ResponseWriter) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := time.Now().Add(-time.Hour)
	kept := s.mailSent[:0]
	for _, t := range s.mailSent {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	s.mailSent = kept
	if len(kept) >= 30 {
		writeError(w, http.StatusTooManyRequests, "too many emails in the last hour; try again later")
		return false
	}
	s.mailSent = append(s.mailSent, time.Now())
	return true
}

func (s *Server) handleTestMail(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in struct {
		To string `json:"to"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	to, err := mail.CleanAddress(in.To)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Field: "to"})
		return
	}
	c, err := s.mailConfig(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if !s.mailLimit(w) {
		return
	}
	if err := mail.Send(r.Context(), c, to, "RyProx test message", "This is a test message from RyProx. Email is set up correctly.\n"); err != nil {
		writeJSON(w, http.StatusBadGateway, apiError{Error: err.Error(), Field: "to"})
		return
	}
	s.audit(r, u.Username, "mail.test", to)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

var linkTokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{20,128}$`)

// handleMailLink emails an invite or reset link that was just created. The
// link itself is only known to the admin's browser, which sends it back.
func (s *Server) handleMailLink(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in struct {
		To    string `json:"to"`
		URL   string `json:"url"`
		Reset bool   `json:"reset"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	to, err := mail.CleanAddress(in.To)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Field: "to"})
		return
	}
	base := s.inviteBase()
	prefix := base + proxy.PortalPrefix + "invite#"
	if base == "" || !strings.HasPrefix(in.URL, prefix) || !linkTokenRE.MatchString(strings.TrimPrefix(in.URL, prefix)) {
		writeError(w, http.StatusBadRequest, "only links to this server's sign-in page can be emailed (set a sign-in domain first)")
		return
	}
	c, err := s.mailConfig(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if !c.Enabled() {
		writeError(w, http.StatusBadRequest, "set up email under Settings first")
		return
	}
	if !s.mailLimit(w) {
		return
	}
	host := s.Settings().SignInHostname()
	subject := "Your invitation to " + host
	body := "Hello,\n\nYou've been invited to " + host + ". Open this link to choose a password and set up your authenticator app:\n\n" +
		in.URL + "\n\nThe link works once and stops working after 7 days.\n"
	if in.Reset {
		subject = "Reset your sign-in for " + host
		body = "Hello,\n\nAn administrator created this link so you can set a new password and authenticator for " + host + ":\n\n" +
			in.URL + "\n\nThe link works once and stops working after 24 hours. If you didn't ask for it, you can ignore this message.\n"
	}
	if err := mail.Send(r.Context(), c, to, subject, body); err != nil {
		writeJSON(w, http.StatusBadGateway, apiError{Error: err.Error(), Field: "to"})
		return
	}
	what := "invite"
	if in.Reset {
		what = "reset"
	}
	s.audit(r, u.Username, "mail.link", what+" → "+to)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// Traffic.

func (s *Server) handleTraffic(w http.ResponseWriter, _ *http.Request, _ *store.User, _ *store.Session) {
	writeJSON(w, http.StatusOK, s.Engine.Traffic.View(300))
}

// Backup.

// handleBackup returns the database, secret key and certificates in one
// file, encrypted with a passphrase. It asks for the admin's password
// again and can't be used with an access token: the file holds everything.
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request, u *store.User, sess *store.Session) {
	var in struct {
		Password   string `json:"password"`
		Passphrase string `json:"passphrase"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if sess == nil || sess.ID == 0 {
		writeError(w, http.StatusForbidden, "backups can't be made with an access token; sign in with a browser")
		return
	}
	if s.DataDir == "" {
		writeError(w, http.StatusServiceUnavailable, "backups aren't available on this server")
		return
	}
	if len(in.Passphrase) < backup.MinPassphrase {
		writeJSON(w, http.StatusBadRequest, apiError{Error: fmt.Sprintf("use at least %d characters", backup.MinPassphrase), Field: "passphrase"})
		return
	}
	key := fmt.Sprintf("pw:%d", u.ID)
	if ok, wait := s.limiter.Begin(key); !ok {
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("too many attempts; try again in %s", wait.Round(time.Second)))
		return
	}
	if ok, _ := auth.VerifyPassword(r.Context(), in.Password, u.PasswordHash); !ok {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "password is wrong", Field: "password"})
		return
	}
	s.limiter.Reset(key)
	tmp, err := os.MkdirTemp(s.DataDir, ".backup-")
	if err != nil {
		s.writeErr(w, err)
		return
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	db := filepath.Join(tmp, "ryprox.db")
	if err := s.Store.SnapshotTo(r.Context(), db); err != nil {
		s.writeErr(w, err)
		return
	}
	data, err := backup.Pack(db, s.DataDir, in.Passphrase)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	s.audit(r, u.Username, "backup.download", "")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="ryprox-`+time.Now().Format("2006-01-02")+`.rybackup"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}
