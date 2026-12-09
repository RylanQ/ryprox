// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPackUnpack(t *testing.T) {
	src := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(src, "snapshot.db"), []byte("DATABASE"), 0o600))
	must(os.WriteFile(filepath.Join(src, "secret.key"), []byte("0123456789abcdef0123456789abcdef"), 0o600))
	must(os.MkdirAll(filepath.Join(src, "certs", "letsencrypt"), 0o700))
	must(os.WriteFile(filepath.Join(src, "certs", "letsencrypt", "app.example.com"), []byte("CERT"), 0o600))

	if _, err := Pack(filepath.Join(src, "snapshot.db"), src, "short"); err == nil {
		t.Fatal("a short passphrase was accepted")
	}
	data, err := Pack(filepath.Join(src, "snapshot.db"), src, "correct horse battery")
	must(err)
	if bytes.Contains(data, []byte("DATABASE")) || bytes.Contains(data, []byte("0123456789abcdef")) {
		t.Fatal("the backup is not encrypted")
	}

	dst := t.TempDir()
	if _, err := Unpack(data, "wrong passphrase!", dst, false); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	tampered := append([]byte(nil), data...)
	tampered[len(tampered)-5] ^= 1
	if _, err := Unpack(tampered, "correct horse battery", dst, false); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("tampered file: %v", err)
	}
	if _, err := Unpack([]byte("hello"), "correct horse battery", dst, false); err == nil {
		t.Fatal("junk accepted")
	}
	files, err := Unpack(data, "correct horse battery", dst, false)
	must(err)
	if len(files) != 3 {
		t.Fatalf("files: %v", files)
	}
	for name, want := range map[string]string{"ryprox.db": "DATABASE", "secret.key": "0123456789abcdef0123456789abcdef", "certs/letsencrypt/app.example.com": "CERT"} {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name)))
		if err != nil || string(got) != want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if _, err := Unpack(data, "correct horse battery", dst, false); err == nil {
		t.Fatal("an existing database was overwritten without --force")
	}
	if _, err := Unpack(data, "correct horse battery", dst, true); err != nil {
		t.Fatalf("force: %v", err)
	}
}
