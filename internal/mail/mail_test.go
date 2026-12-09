// SPDX-License-Identifier: AGPL-3.0-only

package mail

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
)

// fakeSMTP accepts one message without encryption and returns what it got.
func fakeSMTP(t *testing.T) (port int, got chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got = make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		say("220 test")
		var all strings.Builder
		data := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			all.WriteString(line)
			switch {
			case data && line == ".\r\n":
				data = false
				say("250 ok")
			case data:
			case strings.HasPrefix(line, "EHLO"):
				say("250-test\r\n250 8BITMIME")
			case strings.HasPrefix(line, "DATA"):
				data = true
				say("354 go")
			case strings.HasPrefix(line, "QUIT"):
				say("221 bye")
				got <- all.String()
				return
			default:
				say("250 ok")
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestSend(t *testing.T) {
	port, got := fakeSMTP(t)
	c := Config{Host: "127.0.0.1", Port: port, Security: SecurityNone, From: "RyProx <ryprox@example.com>"}
	if _, err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	err := Send(context.Background(), c, "Sam <sam@example.org>", "Hello\r\nBcc: evil@example.net", "Line one\n.\nhttps://login.example.com/.ryprox/invite#tok\n")
	if err != nil {
		t.Fatal(err)
	}
	msg := <-got
	for _, want := range []string{"MAIL FROM:<ryprox@example.com>", "RCPT TO:<sam@example.org>", "To: <sam@example.org>", "invite#tok", "\r\n..\r\n"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "\r\nBcc:") {
		t.Errorf("a header was injected through the subject:\n%s", msg)
	}

	if err := Send(context.Background(), c, "not an address", "s", "b"); err == nil {
		t.Error("a bad recipient was accepted")
	}
	// STARTTLS is required when chosen: a server without it is refused.
	port2, _ := fakeSMTP(t)
	strict := Config{Host: "127.0.0.1", Port: port2, Security: SecuritySTARTTLS, From: "a@example.com"}
	if err := Send(context.Background(), strict, "sam@example.org", "s", "b"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("unencrypted server with STARTTLS required: %v", err)
	}
	for _, bad := range []Config{{Host: "smtp.example.com:25", From: "a@example.com"}, {Host: "smtp.example.com", From: "nope"}, {Host: "smtp.example.com", From: "a@example.com", Security: "weird"}} {
		if _, err := bad.Normalize(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	def := Config{Host: "smtp.example.com", From: "a@example.com"}
	if _, err := def.Normalize(); err != nil || def.Port != 587 || def.Security != SecuritySTARTTLS {
		t.Errorf("defaults: %+v %v", def, err)
	}
}
