// SPDX-License-Identifier: AGPL-3.0-only

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rylanq/ryprox/internal/store"
)

// Limits for one forwarded port.
const (
	maxPortConns  = 4096
	udpIdle       = 90 * time.Second
	portDialLimit = 10 * time.Second
)

// portManager runs the listeners for tcp and udp routes.
type portManager struct {
	e    *Engine
	mu   sync.Mutex
	live map[string]*portListener // by route name, e.g. "tcp:25565"
	errs map[int64]string
}

func newPortManager(e *Engine) *portManager {
	return &portManager{e: e, live: map[string]*portListener{}, errs: map[int64]string{}}
}

func (m *portManager) errors() map[int64]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[int64]string, len(m.errs))
	for k, v := range m.errs {
		out[k] = v
	}
	return out
}

// sync starts, updates and stops listeners to match the enabled port routes.
func (m *portManager) sync(ports []*liveRoute) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[string]*liveRoute{}
	for _, lr := range ports {
		want[lr.route.Hostname] = lr
	}
	for key, pl := range m.live {
		lr, ok := want[key]
		if ok && lr.route.Config.Forward == pl.lr.Load().route.Config.Forward {
			continue
		}
		pl.stop()
		delete(m.live, key)
	}
	m.errs = map[int64]string{}
	for key, lr := range want {
		if pl, ok := m.live[key]; ok {
			old := pl.lr.Swap(lr)
			a, _ := json.Marshal(old.route.Config.Rules)
			b, _ := json.Marshal(lr.route.Config.Rules)
			if string(a) != string(b) {
				pl.dropAll() // people reconnect and meet the new rules
			}
			continue
		}
		pl := &portListener{e: m.e, conns: map[io.Closer]struct{}{}}
		pl.lr.Store(lr)
		if err := pl.start(); err != nil {
			m.errs[lr.route.ID] = portError(err, lr.route.Config.Forward.Port)
			m.e.log.Warn("could not open a forwarded port", "route", key, "err", err)
			continue
		}
		m.live[key] = pl
	}
}

func portError(err error, port int) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		switch msg := op.Err.Error(); {
		case strings.Contains(msg, "address already in use"):
			return "Port " + strconv.Itoa(port) + " is already used by another program on this server."
		case strings.Contains(msg, "permission denied"):
			return "RyProx isn't allowed to open port " + strconv.Itoa(port) + " on this server."
		}
	}
	return err.Error()
}

type portListener struct {
	e      *Engine
	lr     atomic.Pointer[liveRoute]
	closer io.Closer
	mu     sync.Mutex
	conns  map[io.Closer]struct{}
	closed bool
}

func (p *portListener) start() error {
	cfg := p.lr.Load().route.Config
	addr := ":" + strconv.Itoa(cfg.Forward.Port)
	if cfg.Kind == store.KindUDP {
		pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			return err
		}
		p.closer = pc
		go p.serveUDP(pc)
		return nil
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	p.closer = ln
	go p.serveTCP(ln)
	return nil
}

func (p *portListener) stop() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	_ = p.closer.Close()
	p.dropAll()
}

func (p *portListener) dropAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for c := range p.conns {
		_ = c.Close()
	}
}

// track registers a connection so it can be closed with the listener.
// It refuses when the port is at its limit or closing.
func (p *portListener) track(c io.Closer) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.conns) >= maxPortConns {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *portListener) untrack(c io.Closer) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

// admit applies the checks a web request gets before sign-in: expiry, bans,
// address rules and the rate limit.
func (p *portListener) admit(remote string) (*liveRoute, bool) {
	lr := p.lr.Load()
	if lr.route.Config.Expired(time.Now()) {
		return lr, false
	}
	if b := p.e.blocked.Load(); b != nil && b.f != nil && b.f(remote) {
		return lr, false
	}
	if !lr.rules.allows(remote, p.e.country) {
		return lr, false
	}
	if lr.limiter != nil && !lr.limiter.allow(clientKey(remote)) {
		return lr, false
	}
	return lr, true
}

func (p *portListener) record(lr *liveRoute, method, remote string, start time.Time, status int, n int64) {
	ip := remote
	if h, _, err := net.SplitHostPort(remote); err == nil {
		ip = h
	}
	p.e.Traffic.Record(Hit{At: start, RouteID: lr.route.ID, Host: lr.route.Hostname, Method: method, Status: status, Bytes: n,
		Millis: time.Since(start).Milliseconds(), IP: ip})
}

func (p *portListener) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go p.handleTCP(c)
	}
}

func (p *portListener) handleTCP(c net.Conn) {
	defer func() { _ = c.Close() }()
	start, remote := time.Now(), c.RemoteAddr().String()
	lr, ok := p.admit(remote)
	if !ok {
		p.record(lr, "TCP", remote, start, 403, 0)
		return
	}
	if !p.track(c) {
		return
	}
	defer p.untrack(c)
	f := lr.route.Config.Forward
	ctx, cancel := context.WithTimeout(context.Background(), portDialLimit)
	up, err := p.e.DialTarget(ctx, f.Site, f.Address)
	cancel()
	if err != nil {
		p.e.log.Debug("forwarded port: service not reachable", "route", lr.route.Hostname, "err", err)
		p.record(lr, "TCP", remote, start, 502, 0)
		return
	}
	defer func() { _ = up.Close() }()
	var out atomic.Int64
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn, count bool) {
		n, _ := io.Copy(dst, src)
		if count {
			out.Add(n)
		}
		// Tell the other side no more data is coming, and don't wait for
		// its answer forever.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = dst.SetDeadline(time.Now().Add(time.Minute))
		_ = src.SetDeadline(time.Now().Add(time.Minute))
		done <- struct{}{}
	}
	go pipe(up, c, false)
	go pipe(c, up, true)
	<-done
	<-done
	p.record(lr, "TCP", remote, start, 200, out.Load())
}

type udpSession struct {
	up   net.Conn
	last atomic.Int64
}

func (p *portListener) serveUDP(pc net.PacketConn) {
	sessions := map[string]*udpSession{}
	var mu sync.Mutex
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		key := addr.String()
		mu.Lock()
		s := sessions[key]
		mu.Unlock()
		if s == nil {
			start := time.Now()
			lr, ok := p.admit(key)
			if !ok {
				p.record(lr, "UDP", key, start, 403, 0)
				continue
			}
			up, err := (&net.Dialer{Timeout: portDialLimit}).Dial("udp", lr.route.Config.Forward.Address)
			if err != nil {
				p.record(lr, "UDP", key, start, 502, 0)
				continue
			}
			if !p.track(up) {
				_ = up.Close()
				continue
			}
			s = &udpSession{up: up}
			s.last.Store(time.Now().UnixNano())
			mu.Lock()
			sessions[key] = s
			mu.Unlock()
			go func() {
				var out int64
				defer func() {
					mu.Lock()
					delete(sessions, key)
					mu.Unlock()
					p.untrack(up)
					_ = up.Close()
					p.record(lr, "UDP", key, start, 200, out)
				}()
				reply := make([]byte, 65535)
				for {
					_ = up.SetReadDeadline(time.Now().Add(15 * time.Second))
					m, err := up.Read(reply)
					if err != nil {
						var ne net.Error
						if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, s.last.Load())) < udpIdle {
							continue
						}
						return
					}
					s.last.Store(time.Now().UnixNano())
					if _, err := pc.WriteTo(reply[:m], addr); err != nil {
						return
					}
					out += int64(m)
				}
			}()
		}
		s.last.Store(time.Now().UnixNano())
		_, _ = s.up.Write(buf[:n])
	}
}
