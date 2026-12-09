// SPDX-License-Identifier: AGPL-3.0-only

// Package mail sends plain-text email through an SMTP server.
package mail

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	netmail "net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// How the connection to the mail server is protected.
const (
	SecuritySTARTTLS = "starttls" // usually port 587
	SecurityTLS      = "tls"      // usually port 465
	SecurityNone     = "none"     // only for a mail relay on the same machine or network
)

// Config is the outgoing mail server.
type Config struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	From     string `json:"from"` // e.g. RyProx <ryprox@example.com>
}

// Enabled reports whether a mail server is set.
func (c Config) Enabled() bool { return c.Host != "" }

// Normalize checks the settings and fills in defaults.
func (c *Config) Normalize() (field string, err error) {
	c.Host = strings.TrimSpace(c.Host)
	c.Username = strings.TrimSpace(c.Username)
	c.From = strings.TrimSpace(c.From)
	if c.Host == "" {
		*c = Config{}
		return "", nil
	}
	if strings.ContainsAny(c.Host, " /:@") || len(c.Host) > 253 {
		return "host", errors.New("enter the mail server's name, like smtp.example.com")
	}
	switch c.Security {
	case "":
		c.Security = SecuritySTARTTLS
	case SecuritySTARTTLS, SecurityTLS, SecurityNone:
	default:
		return "security", errors.New("choose how the connection is protected")
	}
	if c.Port == 0 {
		c.Port = map[string]int{SecuritySTARTTLS: 587, SecurityTLS: 465, SecurityNone: 25}[c.Security]
	}
	if c.Port < 1 || c.Port > 65535 {
		return "port", errors.New("enter a port between 1 and 65535")
	}
	a, err := netmail.ParseAddress(c.From)
	if err != nil {
		return "from", errors.New("enter the address mail is sent from, like ryprox@example.com")
	}
	c.From = a.String()
	return "", nil
}

// CleanAddress returns the bare address in s, or an error.
func CleanAddress(s string) (string, error) {
	a, err := netmail.ParseAddress(strings.TrimSpace(s))
	if err != nil || strings.ContainsAny(a.Address, "\r\n") {
		return "", errors.New("enter a valid email address")
	}
	return a.Address, nil
}

// Send delivers one plain-text message.
func Send(ctx context.Context, c Config, to, subject, body string) error {
	if !c.Enabled() {
		return errors.New("no mail server is set up")
	}
	to, err := CleanAddress(to)
	if err != nil {
		return err
	}
	from, err := netmail.ParseAddress(c.From)
	if err != nil {
		return errors.New("the sender address is not valid")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	tlsConf := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	if c.Security == SecurityTLS {
		conn, err = (&tls.Dialer{Config: tlsConf}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("could not reach the mail server: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("the mail server did not answer properly: %w", err)
	}
	defer func() { _ = cl.Close() }()
	if c.Security == SecuritySTARTTLS {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("the mail server doesn't offer an encrypted connection (STARTTLS)")
		}
		if err := cl.StartTLS(tlsConf); err != nil {
			return fmt.Errorf("could not secure the connection: %w", err)
		}
	}
	if c.Username != "" {
		// PlainAuth refuses to send the password over an unencrypted
		// connection unless the server is this machine.
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.Host)); err != nil {
			return fmt.Errorf("the mail server refused the username or password: %w", err)
		}
	}
	if err := cl.Mail(from.Address); err != nil {
		return fmt.Errorf("the mail server refused the sender: %w", err)
	}
	if err := cl.Rcpt(to); err != nil {
		return fmt.Errorf("the mail server refused the recipient: %w", err)
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(message(from, to, subject, body, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("the mail server did not accept the message: %w", err)
	}
	return cl.Quit()
}

func message(from *netmail.Address, to, subject, body string, now time.Time) []byte {
	subject = strings.NewReplacer("\r", " ", "\n", " ").Replace(subject)
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := "localhost"
	if _, d, ok := strings.Cut(from.Address, "@"); ok {
		domain = d
	}
	var b strings.Builder
	b.WriteString("From: " + from.String() + "\r\n")
	b.WriteString("To: <" + to + ">\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("Date: " + now.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: <" + hex.EncodeToString(id) + "@" + domain + ">\r\n")
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	b.WriteString("\r\n")
	return []byte(b.String())
}
