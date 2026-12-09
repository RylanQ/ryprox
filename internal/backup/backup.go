// SPDX-License-Identifier: AGPL-3.0-only

// Package backup packs RyProx's data (database, secret key, certificates)
// into one file encrypted with a passphrase, and unpacks it again.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	magic = "RYPROX-BACKUP-1\n"
	// MinPassphrase is the shortest passphrase accepted for a backup.
	MinPassphrase = 12
	maxFile       = 64 << 20
	maxTotal      = 512 << 20
)

func key(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 2, chacha20poly1305.KeySize)
}

// Pack returns the encrypted backup. dbPath is a consistent copy of the
// database; the secret key and certificates are read from dataDir.
func Pack(dbPath, dataDir, passphrase string) ([]byte, error) {
	if len(passphrase) < MinPassphrase {
		return nil, fmt.Errorf("the passphrase must be at least %d characters", MinPassphrase)
	}
	var plain bytes.Buffer
	zw := gzip.NewWriter(&plain)
	tw := tar.NewWriter(zw)
	add := func(name, file string) error {
		data, err := os.ReadFile(file) //nolint:gosec // inside the data directory
		if err != nil {
			return err
		}
		if len(data) > maxFile {
			return nil
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: time.Now()}); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	}
	if err := add("ryprox.db", dbPath); err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if err := add("secret.key", filepath.Join(dataDir, "secret.key")); err != nil {
		return nil, fmt.Errorf("secret key: %w", err)
	}
	certs := filepath.Join(dataDir, "certs")
	_ = filepath.WalkDir(certs, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil //nolint:nilerr // certificates are optional: they can be issued again
		}
		rel, err := filepath.Rel(certs, p)
		if err != nil || strings.HasSuffix(rel, ".tmp") {
			return nil //nolint:nilerr // see above
		}
		return add("certs/"+filepath.ToSlash(rel), p)
	})
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key(passphrase, salt))
	if err != nil {
		return nil, err
	}
	out := append([]byte(magic), salt...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plain.Bytes(), []byte(magic)), nil
}

// ErrPassphrase means the passphrase is wrong or the file is damaged.
var ErrPassphrase = errors.New("wrong passphrase, or the backup file is damaged")

// Unpack decrypts a backup into dir, which must not hold a database yet
// unless overwrite is set. It returns the names of the files written.
func Unpack(data []byte, passphrase, dir string, overwrite bool) ([]string, error) {
	head := len(magic) + 16 + chacha20poly1305.NonceSizeX
	if len(data) < head || string(data[:len(magic)]) != magic {
		return nil, errors.New("this is not a RyProx backup file")
	}
	salt, nonce := data[len(magic):len(magic)+16], data[len(magic)+16:head]
	aead, err := chacha20poly1305.NewX(key(passphrase, salt))
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, data[head:], []byte(magic))
	if err != nil {
		return nil, ErrPassphrase
	}
	if !overwrite {
		if _, err := os.Stat(filepath.Join(dir, "ryprox.db")); err == nil {
			return nil, fmt.Errorf("%s already holds a RyProx database; use --force to replace it", dir)
		}
	}
	zr, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(zr)
	var written []string
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(h.Name)
		ok := name == "ryprox.db" || name == "secret.key" || (strings.HasPrefix(name, "certs/") && !strings.Contains(name, ".."))
		if h.Typeflag != tar.TypeReg || !ok || name != h.Name || h.Size > maxFile {
			continue
		}
		if total += h.Size; total > maxTotal {
			return nil, errors.New("the backup is too large")
		}
		content, err := io.ReadAll(io.LimitReader(tr, maxFile))
		if err != nil {
			return nil, err
		}
		dst := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		if name == "ryprox.db" {
			// Leftovers of the old database must not be replayed into the new one.
			_ = os.Remove(dst + "-wal")
			_ = os.Remove(dst + "-shm")
		}
		if err := os.WriteFile(dst, content, 0o600); err != nil {
			return nil, err
		}
		written = append(written, name)
	}
	if len(written) < 2 || written[0] != "ryprox.db" {
		return nil, errors.New("the backup holds no database")
	}
	return written, nil
}
