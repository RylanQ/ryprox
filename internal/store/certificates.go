// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Certificate sources.
const (
	CertUpload = "upload" // certificate and key supplied by an admin
	CertDNS    = "dns"    // issued with a DNS challenge and renewed automatically
)

// Certificate is an HTTPS certificate kept in the database: one an admin
// uploaded, or one issued through a DNS challenge (the only way to get a
// wildcard certificate).
type Certificate struct {
	ID        int64     `json:"id"`
	Source    string    `json:"source"`
	Domains   []string  `json:"domains"`
	CertPEM   string    `json:"-"`
	Key       string    `json:"-"` // sealed private key (PEM)
	DNS       string    `json:"-"` // sealed DNS provider settings, for renewals
	Provider  string    `json:"provider"`
	Issuer    string    `json:"issuer"`
	NotAfter  time.Time `json:"notAfter,omitzero"`
	LastError string    `json:"lastError"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

const certCols = "id, source, domains, cert_pem, key, dns, provider, issuer, not_after, last_error, created_at, updated_at"

func scanCert(row interface{ Scan(...any) error }) (*Certificate, error) {
	var c Certificate
	var domains string
	var notAfter, created, updated int64
	if err := row.Scan(&c.ID, &c.Source, &domains, &c.CertPEM, &c.Key, &c.DNS, &c.Provider, &c.Issuer, &notAfter, &c.LastError, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(domains), &c.Domains)
	if notAfter > 0 {
		c.NotAfter = time.Unix(notAfter, 0)
	}
	c.CreatedAt, c.UpdatedAt = time.Unix(created, 0), time.Unix(updated, 0)
	return &c, nil
}

// ListCertificates returns every stored certificate, oldest first.
func (s *Store) ListCertificates(ctx context.Context) ([]Certificate, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+certCols+" FROM certificates ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Certificate{}
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// GetCertificate returns one stored certificate.
func (s *Store) GetCertificate(ctx context.Context, id int64) (*Certificate, error) {
	return scanCert(s.db.QueryRowContext(ctx, "SELECT "+certCols+" FROM certificates WHERE id = ?", id))
}

func notAfterUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// CreateCertificate saves a new certificate and sets its ID.
func (s *Store) CreateCertificate(ctx context.Context, c *Certificate) error {
	domains, _ := json.Marshal(c.Domains)
	t := now()
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO certificates (source, domains, cert_pem, key, dns, provider, issuer, not_after, last_error, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		c.Source, string(domains), c.CertPEM, c.Key, c.DNS, c.Provider, c.Issuer, notAfterUnix(c.NotAfter), c.LastError, t, t)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	c.CreatedAt, c.UpdatedAt = time.Unix(t, 0), time.Unix(t, 0)
	return nil
}

// SetCertificateIssued stores a newly issued certificate and its key.
func (s *Store) SetCertificateIssued(ctx context.Context, id int64, certPEM, sealedKey, issuer string, notAfter time.Time) error {
	return s.mustChange(s.db.ExecContext(ctx,
		"UPDATE certificates SET cert_pem = ?, key = ?, issuer = ?, not_after = ?, last_error = '', updated_at = ? WHERE id = ?",
		certPEM, sealedKey, issuer, notAfterUnix(notAfter), now(), id))
}

// SetCertificateError records why issuing or renewing failed.
func (s *Store) SetCertificateError(ctx context.Context, id int64, msg string) error {
	return s.mustChange(s.db.ExecContext(ctx, "UPDATE certificates SET last_error = ?, updated_at = ? WHERE id = ?", msg, now(), id))
}

// DeleteCertificate removes a stored certificate.
func (s *Store) DeleteCertificate(ctx context.Context, id int64) error {
	return s.mustChange(s.db.ExecContext(ctx, "DELETE FROM certificates WHERE id = ?", id))
}

func (s *Store) mustChange(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
