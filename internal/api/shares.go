// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rylanq/ryprox/internal/auth"
	"github.com/rylanq/ryprox/internal/mail"
	"github.com/rylanq/ryprox/internal/proxy"
	"github.com/rylanq/ryprox/internal/store"
)

// Share links let someone without an account open one private site for a
// limited time. Opening the link sets a signed cookie on that site only;
// every request then checks that the link still exists and hasn't expired.

const (
	sharePurp     = "share-session"
	shareCookie   = "ryprox-share"
	maxShareHours = 30 * 24
	sharePath     = proxy.PortalPrefix + "share"
)

type shareClaims struct {
	Share   int64  `json:"s"`
	Host    string `json:"h"`
	Expires int64  `json:"e"`
}

func shareHash(token string) string { return hex.EncodeToString(auth.HashToken(token)) }

// shareable reports whether a route can have share links.
func shareable(rt *store.Route) string {
	switch {
	case rt.Config.IsPort() || rt.Config.Kind != store.KindProxy:
		return "only routes that send a domain to a service can be shared"
	case rt.Config.Access.IsPublic():
		return "this route is public already; anyone can open it"
	case strings.HasPrefix(rt.Hostname, "*"):
		return "a wildcard route can't be shared; share a route with a full name"
	}
	return ""
}

func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request, _ *store.User, _ *store.Session) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	list, err := s.Store.ListShares(r.Context(), id)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"shares": list})
}

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var in struct {
		Label    string `json:"label"`
		Hours    int    `json:"hours"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	rt, err := s.Store.GetRoute(r.Context(), id)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if why := shareable(rt); why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	if !s.Certs.Serves(rt.Hostname) {
		writeError(w, http.StatusBadRequest, "share links need HTTPS; turn it on under Settings first")
		return
	}
	in.Label = strings.TrimSpace(in.Label)
	if in.Label == "" || len(in.Label) > 60 || strings.ContainsAny(in.Label, "\r\n") {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "say who the link is for, in up to 60 characters", Field: "label"})
		return
	}
	if in.Hours < 1 || in.Hours > maxShareHours {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "choose between 1 hour and 30 days", Field: "hours"})
		return
	}
	sh := &store.Share{RouteID: id, Label: in.Label, ExpiresAt: time.Now().Add(time.Duration(in.Hours) * time.Hour), CreatedBy: u.Username}
	if in.Password != "" {
		if len(in.Password) < 6 || len(in.Password) > 200 {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "use at least 6 characters, or leave it empty", Field: "password"})
			return
		}
		if sh.PasswordHash, err = auth.HashPassword(r.Context(), in.Password); err != nil {
			s.writeErr(w, err)
			return
		}
	}
	token, err := auth.NewToken()
	if err != nil {
		s.writeErr(w, err)
		return
	}
	sh.TokenHash = shareHash(token)
	if err := s.Store.CreateShare(r.Context(), sh); err != nil {
		s.writeErr(w, err)
		return
	}
	s.audit(r, u.Username, "share.create", fmt.Sprintf("%s for %q until %s", rt.Hostname, sh.Label, sh.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")))
	writeJSON(w, http.StatusCreated, map[string]any{"share": sh, "url": s.siteURL(rt.Hostname) + sharePath + "?t=" + token})
}

func (s *Server) handleDeleteShare(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	sh, err := s.Store.GetShare(r.Context(), id)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if err := s.Store.DeleteShare(r.Context(), id); err != nil {
		s.writeErr(w, err)
		return
	}
	s.audit(r, u.Username, "share.revoke", sh.Label)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// liveShare returns the share for a token if it is valid for this route.
func (s *Server) liveShare(ctx context.Context, token string, route *store.Route) *store.Share {
	if len(token) < 20 || len(token) > 100 {
		return nil
	}
	sh, err := s.Store.GetShareByHash(ctx, shareHash(token))
	if err != nil || sh.RouteID != route.ID || time.Now().After(sh.ExpiresAt) || shareable(route) != "" {
		return nil
	}
	return sh
}

func shareGone(w http.ResponseWriter) {
	proxy.WritePage(w, http.StatusGone, "Link not valid", "This link has expired or been removed. Ask whoever sent it for a new one.")
}

// handleShare shows the page behind a share link (GET) and lets the
// visitor in when they press its button (POST). Nothing happens on GET, so
// chat apps that preview links don't use the link up or see the site.
func (s *Server) handleShare(w http.ResponseWriter, r *http.Request, route *store.Route) {
	if r.TLS == nil {
		proxy.WritePage(w, http.StatusBadRequest, "HTTPS needed", "Share links only work over HTTPS.")
		return
	}
	token := r.URL.Query().Get("t")
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			shareGone(w)
			return
		}
		token = r.PostForm.Get("t")
	}
	sh := s.liveShare(r.Context(), token, route)
	if sh == nil {
		shareGone(w)
		return
	}
	page := func(code int, msg string) {
		proxy.WriteFormPage(w, code, "Open "+route.Hostname, msg, sharePath, map[string]string{"t": token}, sh.HasPassword, "Open")
	}
	if r.Method != http.MethodPost {
		msg := "You've been given access to this site until " + sh.ExpiresAt.UTC().Format("2 January 2006, 15:04 UTC") + "."
		if sh.HasPassword {
			msg += " Enter the password you were given."
		}
		page(http.StatusOK, msg)
		return
	}
	if sh.HasPassword {
		key := fmt.Sprintf("share:%d", sh.ID)
		if ok, wait := s.limiter.Begin(key); !ok {
			page(http.StatusTooManyRequests, "Too many wrong passwords. Try again in "+wait.Round(time.Second).String()+".")
			return
		}
		if ok, _ := auth.VerifyPassword(r.Context(), r.PostForm.Get("password"), sh.PasswordHash); !ok {
			page(http.StatusUnauthorized, "That password isn't right.")
			return
		}
		s.limiter.Reset(key)
	}
	b, _ := json.Marshal(shareClaims{Share: sh.ID, Host: route.Hostname, Expires: sh.ExpiresAt.Unix()})
	p := base64.RawURLEncoding.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{Name: "__Host-" + shareCookie, Value: p + "." + s.Box.MAC(sharePurp, p), Path: "/",
		Expires: sh.ExpiresAt, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	s.audit(r, proxy.GuestPrefix+sh.Label, "share.open", route.Hostname)
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// shareGuest lets a visitor in who holds a share cookie for this route.
func (s *Server) shareGuest(r *http.Request, route *store.Route) (string, func() bool, bool) {
	c, err := r.Cookie("__Host-" + shareCookie)
	if err != nil || r.TLS == nil {
		return "", nil, false
	}
	p, mac, ok := strings.Cut(c.Value, ".")
	if !ok || subtle.ConstantTimeCompare([]byte(mac), []byte(s.Box.MAC(sharePurp, p))) != 1 {
		return "", nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(p)
	var cl shareClaims
	if err != nil || json.Unmarshal(raw, &cl) != nil || cl.Host != route.Hostname {
		return "", nil, false
	}
	id, host := cl.Share, route.Hostname
	check := func(ctx context.Context, rt *store.Route) *store.Share {
		sh, err := s.Store.GetShare(ctx, id)
		if err != nil || sh.RouteID != rt.ID || time.Now().After(sh.ExpiresAt) || shareable(rt) != "" {
			return nil
		}
		return sh
	}
	sh := check(r.Context(), route)
	if sh == nil {
		return "", nil, false
	}
	still := func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rt, ok := s.Engine.Route(host)
		return ok && check(ctx, rt) != nil
	}
	return proxy.GuestPrefix + sh.Label, still, true
}

// handleMailShare emails a share link that was just created. The link is
// only known to the admin's browser, which sends it back; it must match
// the share it claims to be for.
func (s *Server) handleMailShare(w http.ResponseWriter, r *http.Request, u *store.User, _ *store.Session) {
	var in struct {
		To    string `json:"to"`
		URL   string `json:"url"`
		Share int64  `json:"share"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	to, err := mail.CleanAddress(in.To)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Field: "to"})
		return
	}
	sh, err := s.Store.GetShare(r.Context(), in.Share)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	rt, err := s.Store.GetRoute(r.Context(), sh.RouteID)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	token, ok := strings.CutPrefix(in.URL, s.siteURL(rt.Hostname)+sharePath+"?t=")
	if !ok || subtle.ConstantTimeCompare([]byte(shareHash(token)), []byte(sh.TokenHash)) != 1 {
		writeError(w, http.StatusBadRequest, "that isn't the link for this share")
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
	body := "Hello,\n\nYou've been given access to " + rt.Hostname + " until " + sh.ExpiresAt.UTC().Format("2 January 2006, 15:04 UTC") + ". Open this link:\n\n" + in.URL + "\n"
	if sh.HasPassword {
		body += "\nYou'll be asked for a password, which you'll get separately.\n"
	}
	if err := mail.Send(r.Context(), c, to, "Access to "+rt.Hostname, body); err != nil {
		writeJSON(w, http.StatusBadGateway, apiError{Error: err.Error(), Field: "to"})
		return
	}
	s.audit(r, u.Username, "mail.link", "share → "+to)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
