// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Share is a link that lets someone without an account open one private
// route until it expires.
type Share struct {
	ID           int64     `json:"id"`
	RouteID      int64     `json:"routeId"`
	TokenHash    string    `json:"-"`
	Label        string    `json:"label"`
	PasswordHash string    `json:"-"`
	HasPassword  bool      `json:"hasPassword"`
	ExpiresAt    time.Time `json:"expiresAt"`
	CreatedBy    string    `json:"createdBy"`
	CreatedAt    time.Time `json:"createdAt"`
}

const shareCols = "id, route_id, token_hash, label, password_hash, expires_at, created_by, created_at"

func scanShare(row interface{ Scan(...any) error }) (*Share, error) {
	var s Share
	var exp, created int64
	if err := row.Scan(&s.ID, &s.RouteID, &s.TokenHash, &s.Label, &s.PasswordHash, &exp, &s.CreatedBy, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	s.HasPassword = s.PasswordHash != ""
	s.ExpiresAt, s.CreatedAt = time.Unix(exp, 0), time.Unix(created, 0)
	return &s, nil
}

// CreateShare saves a share link and sets its ID.
func (s *Store) CreateShare(ctx context.Context, sh *Share) error {
	t := now()
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO shares (route_id, token_hash, label, password_hash, expires_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		sh.RouteID, sh.TokenHash, sh.Label, sh.PasswordHash, sh.ExpiresAt.Unix(), sh.CreatedBy, t)
	if err != nil {
		return err
	}
	sh.ID, _ = res.LastInsertId()
	sh.CreatedAt, sh.HasPassword = time.Unix(t, 0), sh.PasswordHash != ""
	return nil
}

// ListShares returns a route's unexpired share links, newest first.
func (s *Store) ListShares(ctx context.Context, routeID int64) ([]Share, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+shareCols+" FROM shares WHERE route_id = ? AND expires_at > ? ORDER BY id DESC", routeID, now())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Share{}
	for rows.Next() {
		sh, err := scanShare(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sh)
	}
	return out, rows.Err()
}

// GetShare returns a share link by ID.
func (s *Store) GetShare(ctx context.Context, id int64) (*Share, error) {
	return scanShare(s.db.QueryRowContext(ctx, "SELECT "+shareCols+" FROM shares WHERE id = ?", id))
}

// GetShareByHash returns a share link by the hash of its token.
func (s *Store) GetShareByHash(ctx context.Context, hash string) (*Share, error) {
	return scanShare(s.db.QueryRowContext(ctx, "SELECT "+shareCols+" FROM shares WHERE token_hash = ?", hash))
}

// DeleteShare removes a share link; anyone using it loses access.
func (s *Store) DeleteShare(ctx context.Context, id int64) error {
	return s.mustChange(s.db.ExecContext(ctx, "DELETE FROM shares WHERE id = ?", id))
}

// DeleteDeadShares removes expired links and links to routes that are gone.
func (s *Store) DeleteDeadShares(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM shares WHERE expires_at <= ? OR route_id NOT IN (SELECT id FROM routes)", now())
	return err
}

// SetShareExpiry changes when a share link stops working.
func (s *Store) SetShareExpiry(ctx context.Context, id int64, at time.Time) error {
	return s.mustChange(s.db.ExecContext(ctx, "UPDATE shares SET expires_at = ? WHERE id = ?", at.Unix(), id))
}
