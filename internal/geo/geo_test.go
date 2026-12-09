// SPDX-License-Identifier: AGPL-3.0-only

package geo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCountryDatabase(t *testing.T) {
	raw, err := os.ReadFile("testdata/country-test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	var tgz bytes.Buffer
	zw = gzip.NewWriter(&tgz)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "GeoLite2-Country_20260101/README.txt", Size: 2, Mode: 0o600})
	_, _ = tw.Write([]byte("hi"))
	_ = tw.WriteHeader(&tar.Header{Name: "GeoLite2-Country_20260101/GeoLite2-Country.mmdb", Size: int64(len(raw)), Mode: 0o600})
	_, _ = tw.Write(raw)
	_ = tw.Close()
	_ = zw.Close()

	month := time.Now().UTC().Format("2006-01")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/plain.mmdb":
			_, _ = w.Write(raw)
		case "/db-" + month + ".mmdb.gz":
			_, _ = w.Write(gz.Bytes())
		case "/maxmind.tar.gz":
			_, _ = w.Write(tgz.Bytes())
		case "/junk":
			_, _ = w.Write([]byte("<html>not a database</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	for _, u := range []string{"/plain.mmdb", "/db-{year}-{month}.mmdb.gz", "/maxmind.tar.gz"} {
		dir := t.TempDir()
		d := New(dir, log)
		if d.Country(netip.MustParseAddr("203.0.113.9")) != "" {
			t.Fatal("a country was returned before any database was loaded")
		}
		d.mu.Lock()
		d.url = srv.URL + u
		d.mu.Unlock()
		if err := d.Refresh(ctx); err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		for ip, want := range map[string]string{"203.0.113.9": "DE", "198.51.100.1": "FR", "2001:db8::1": "JP", "192.0.2.1": "", "::ffff:203.0.113.9": "DE"} {
			if got := d.Country(netip.MustParseAddr(ip).Unmap()); got != want {
				t.Errorf("%s: %s is %q, want %q", u, ip, got, want)
			}
		}
		// A restart loads the saved copy without downloading.
		if again := New(dir, log); again.Country(netip.MustParseAddr("198.51.100.1")) != "FR" || !again.Status().Loaded {
			t.Errorf("%s: the saved database was not loaded", u)
		}
	}

	d := New(t.TempDir(), log)
	d.mu.Lock()
	d.url = srv.URL + "/junk"
	d.mu.Unlock()
	if err := d.Refresh(ctx); err == nil || !strings.Contains(d.Status().Error, "not a country database") {
		t.Errorf("junk download: %v, status %+v", err, d.Status())
	}
	if CheckURL("ftp://example.com/x") == nil || CheckURL("https://example.com/x.mmdb") != nil || CheckURL("") != nil {
		t.Error("CheckURL is wrong")
	}
}
