// SPDX-License-Identifier: AGPL-3.0-only

// Package geo tells which country an address is in, using a database in
// MaxMind's .mmdb format (DB-IP and MaxMind both publish free ones).
package geo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

// DBIPURL is DB-IP's free country database. The placeholders are filled
// with the current year and month.
const DBIPURL = "https://download.db-ip.com/free/dbip-country-lite-{year}-{month}.mmdb.gz"

const (
	maxDownload = 100 << 20
	refreshAge  = 7 * 24 * time.Hour
)

// Status describes the database for the Settings page.
type Status struct {
	Loaded  bool      `json:"loaded"`
	Built   time.Time `json:"built,omitzero"`   // when the publisher built it
	Fetched time.Time `json:"fetched,omitzero"` // when this server downloaded it
	Kind    string    `json:"kind"`
	Error   string    `json:"error"`
}

// DB is the country database. The zero value is not usable; call New.
type DB struct {
	path   string
	log    *slog.Logger
	Client *http.Client

	mu      sync.RWMutex
	reader  *maxminddb.Reader
	status  Status
	url     string
	cancel  context.CancelFunc
	running sync.Mutex // one download at a time
}

// New returns a database stored in dir, loading a copy saved earlier.
func New(dir string, log *slog.Logger) *DB {
	d := &DB{path: filepath.Join(dir, "country.mmdb"), log: log, Client: &http.Client{Timeout: 5 * time.Minute}}
	if data, err := os.ReadFile(d.path); err == nil {
		if err := d.use(data); err != nil {
			log.Warn("could not read the saved country database", "err", err)
		} else if fi, err := os.Stat(d.path); err == nil {
			d.status.Fetched = fi.ModTime()
		}
	}
	return d
}

func (d *DB) use(data []byte) error {
	r, err := maxminddb.FromBytes(data)
	if err != nil {
		return errors.New("the file is not a country database in .mmdb format")
	}
	var probe record
	if err := r.Lookup([]byte{8, 8, 8, 8}, &probe); err != nil {
		return errors.New("the file is not a country database in .mmdb format")
	}
	d.mu.Lock()
	d.reader = r
	d.status.Loaded, d.status.Error = true, ""
	d.status.Kind = r.Metadata.DatabaseType
	d.status.Built = time.Unix(int64(r.Metadata.BuildEpoch), 0) //nolint:gosec // a timestamp
	d.mu.Unlock()
	return nil
}

type record struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// Country returns the two-letter country code for ip, or "" if unknown.
func (d *DB) Country(ip netip.Addr) string {
	d.mu.RLock()
	r := d.reader
	d.mu.RUnlock()
	if r == nil || !ip.IsValid() {
		return ""
	}
	var rec record
	if err := r.Lookup(ip.AsSlice(), &rec); err != nil {
		return ""
	}
	return strings.ToUpper(rec.Country.ISOCode)
}

// Status returns the database's state.
func (d *DB) Status() Status {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.status
}

// CheckURL reports whether u can be used as a download address.
func CheckURL(u string) error {
	if u == "" {
		return nil
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		return errors.New("enter a download address that starts with https://")
	}
	return nil
}

// Configure sets where the database is downloaded from ("" turns updates
// off and keeps the current copy). It downloads when there is no copy yet
// or the copy is more than a week old, and checks again every day.
func (d *DB) Configure(u string) {
	d.mu.Lock()
	if d.url == u && (d.cancel != nil || u == "") {
		d.mu.Unlock()
		return
	}
	if d.cancel != nil {
		d.cancel()
		d.cancel = nil
	}
	d.url = u
	if u == "" {
		d.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.mu.Unlock()
	go func() {
		for {
			st := d.Status()
			if !st.Loaded || time.Since(st.Fetched) > refreshAge {
				if err := d.Refresh(ctx); err != nil && ctx.Err() == nil {
					d.log.Warn("could not download the country database", "err", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(24 * time.Hour):
			}
		}
	}()
}

// Close stops the updates.
func (d *DB) Close() { d.Configure("") }

// Refresh downloads the database now.
func (d *DB) Refresh(ctx context.Context) error {
	d.running.Lock()
	defer d.running.Unlock()
	d.mu.RLock()
	u := d.url
	d.mu.RUnlock()
	if u == "" {
		return errors.New("no download address is set")
	}
	err := d.download(ctx, u)
	if err != nil {
		d.mu.Lock()
		d.status.Error = err.Error()
		d.mu.Unlock()
	}
	return err
}

func fill(u string, t time.Time) string {
	return strings.NewReplacer("{year}", t.Format("2006"), "{month}", t.Format("01")).Replace(u)
}

func (d *DB) download(ctx context.Context, u string) error {
	now := time.Now().UTC()
	data, err := d.fetch(ctx, fill(u, now))
	if err != nil && strings.Contains(u, "{month}") {
		// A new month's file can appear a few days late.
		if older, err2 := d.fetch(ctx, fill(u, now.AddDate(0, 0, -now.Day()))); err2 == nil {
			data, err = older, nil
		}
	}
	if err != nil {
		return err
	}
	if data, err = unpack(data); err != nil {
		return err
	}
	if err := d.use(data); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, d.path); err != nil {
		return err
	}
	d.mu.Lock()
	d.status.Fetched = time.Now()
	d.mu.Unlock()
	d.log.Info("country database updated", "kind", d.Status().Kind)
	return nil
}

func (d *DB) fetch(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "RyProx")
	resp, err := d.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, fmt.Errorf("download failed: %w", ue.Err) // the address may hold a licence key
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the download server answered %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxDownload {
		return nil, errors.New("the download is too large to be a country database")
	}
	return data, nil
}

// unpack accepts a plain .mmdb file, a gzipped one, or a .tar.gz archive
// that contains one (MaxMind's format).
func unpack(data []byte) ([]byte, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(zr, maxDownload+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxDownload {
		return nil, errors.New("the download is too large to be a country database")
	}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if err != nil {
			return raw, nil //nolint:nilerr // not an archive: the gzipped file is the database itself
		}
		if h.Typeflag == tar.TypeReg && strings.HasSuffix(h.Name, ".mmdb") {
			return io.ReadAll(io.LimitReader(tr, maxDownload))
		}
	}
}
