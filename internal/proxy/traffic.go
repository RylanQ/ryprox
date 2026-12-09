// SPDX-License-Identifier: AGPL-3.0-only

package proxy

import (
	"bufio"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Hit is one request (or one forwarded connection) seen by this server.
type Hit struct {
	At      time.Time `json:"at"`
	RouteID int64     `json:"routeId"`
	Host    string    `json:"host"`
	Method  string    `json:"method"`
	Path    string    `json:"path"` // without the query string, which may hold secrets
	Status  int       `json:"status"`
	Bytes   int64     `json:"bytes"`
	Millis  int64     `json:"millis"`
	IP      string    `json:"ip"`
	User    string    `json:"user"`
}

const (
	trafficRing = 2000
	bucketSecs  = 300 // five minutes
	bucketCount = 24 * 3600 / bucketSecs
)

type bucket struct {
	slot                           int64
	requests, errors, refused, out int64
}

type routeStat struct {
	host    string
	buckets [bucketCount]bucket
}

// Traffic keeps recent requests and per-route counts for the last day, in
// memory only.
type Traffic struct {
	mu     sync.Mutex
	ring   []Hit
	next   int
	routes map[int64]*routeStat
	since  time.Time
	now    func() time.Time
}

func newTraffic() *Traffic {
	return &Traffic{routes: map[int64]*routeStat{}, since: time.Now(), now: time.Now}
}

// Record adds one hit.
func (t *Traffic) Record(h Hit) {
	if len(h.Path) > 200 {
		h.Path = h.Path[:200]
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.ring) < trafficRing {
		t.ring = append(t.ring, h)
	} else {
		t.ring[t.next] = h
	}
	t.next = (t.next + 1) % trafficRing
	rs := t.routes[h.RouteID]
	if rs == nil {
		rs = &routeStat{}
		t.routes[h.RouteID] = rs
	}
	rs.host = h.Host
	slot := h.At.Unix() / bucketSecs
	b := &rs.buckets[slot%bucketCount]
	if b.slot != slot {
		*b = bucket{slot: slot}
	}
	b.requests++
	b.out += h.Bytes
	switch {
	case h.Status >= 500:
		b.errors++
	case h.Status == http.StatusForbidden || h.Status == http.StatusTooManyRequests:
		b.refused++
	}
}

// Totals are counts over a period.
type Totals struct {
	Requests int64 `json:"requests"`
	Errors   int64 `json:"errors"`  // answered with a server error
	Refused  int64 `json:"refused"` // turned away by rules, limits or access
	Bytes    int64 `json:"bytes"`
}

func (a *Totals) add(b bucket) {
	a.Requests += b.requests
	a.Errors += b.errors
	a.Refused += b.refused
	a.Bytes += b.out
}

// RouteTraffic is one route's counts.
type RouteTraffic struct {
	RouteID int64  `json:"routeId"`
	Host    string `json:"host"`
	Hour    Totals `json:"hour"`
	Day     Totals `json:"day"`
}

// TrafficView is what the Traffic page shows.
type TrafficView struct {
	Since  time.Time      `json:"since"`  // counting started (the last restart)
	Hour   Totals         `json:"hour"`   // all routes
	Day    Totals         `json:"day"`    // all routes
	Series []int64        `json:"series"` // requests per 15 minutes, oldest first, 24 hours
	Routes []RouteTraffic `json:"routes"`
	Recent []Hit          `json:"recent"` // newest first
}

// View summarises traffic. limit caps the recent requests returned.
func (t *Traffic) View(limit int) TrafficView {
	t.mu.Lock()
	defer t.mu.Unlock()
	nowSlot := t.now().Unix() / bucketSecs
	v := TrafficView{Since: t.since, Series: make([]int64, 96), Routes: []RouteTraffic{}, Recent: []Hit{}}
	for id, rs := range t.routes {
		rt := RouteTraffic{RouteID: id, Host: rs.host}
		for _, b := range rs.buckets {
			age := nowSlot - b.slot
			if b.requests == 0 || age < 0 || age >= bucketCount {
				continue
			}
			rt.Day.add(b)
			if age < 12 {
				rt.Hour.add(b)
			}
			v.Series[95-age/3] += b.requests
		}
		if rt.Day.Requests == 0 {
			delete(t.routes, id)
			continue
		}
		v.Hour.Requests += rt.Hour.Requests
		v.Hour.Errors += rt.Hour.Errors
		v.Hour.Refused += rt.Hour.Refused
		v.Hour.Bytes += rt.Hour.Bytes
		v.Day.Requests += rt.Day.Requests
		v.Day.Errors += rt.Day.Errors
		v.Day.Refused += rt.Day.Refused
		v.Day.Bytes += rt.Day.Bytes
		v.Routes = append(v.Routes, rt)
	}
	sort.Slice(v.Routes, func(i, j int) bool {
		if v.Routes[i].Day.Requests != v.Routes[j].Day.Requests {
			return v.Routes[i].Day.Requests > v.Routes[j].Day.Requests
		}
		return v.Routes[i].Host < v.Routes[j].Host
	})
	for i := 1; i <= len(t.ring) && len(v.Recent) < limit; i++ {
		v.Recent = append(v.Recent, t.ring[(t.next-i+trafficRing)%trafficRing])
	}
	return v
}

// recorder notes the status and size of a response as it is written.
type recorder struct {
	http.ResponseWriter
	t      *Traffic
	hit    Hit
	user   string
	status int
	bytes  int64
}

func (t *Traffic) start(w http.ResponseWriter, r *http.Request, host string, routeID int64) *recorder {
	ip := r.RemoteAddr
	if h, _, err := net.SplitHostPort(ip); err == nil {
		ip = h
	}
	return &recorder{ResponseWriter: w, t: t, hit: Hit{At: time.Now(), RouteID: routeID, Host: host, Method: r.Method, Path: r.URL.Path, IP: ip}}
}

func (rec *recorder) done() {
	h := rec.hit
	h.Status, h.Bytes, h.User = rec.status, rec.bytes, rec.user
	if h.Status == 0 {
		h.Status = http.StatusOK
	}
	h.Millis = time.Since(h.At).Milliseconds()
	rec.t.Record(h)
}

func (rec *recorder) WriteHeader(code int) {
	if rec.status == 0 {
		rec.status = code
	}
	rec.ResponseWriter.WriteHeader(code)
}

func (rec *recorder) Write(p []byte) (int, error) {
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	n, err := rec.ResponseWriter.Write(p)
	rec.bytes += int64(n)
	return n, err
}

// Flush, Hijack and Unwrap keep streaming and WebSockets working through
// the recorder.
func (rec *recorder) Flush() { _ = http.NewResponseController(rec.ResponseWriter).Flush() }

func (rec *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if rec.status == 0 {
		rec.status = http.StatusSwitchingProtocols
	}
	return http.NewResponseController(rec.ResponseWriter).Hijack()
}

func (rec *recorder) Unwrap() http.ResponseWriter { return rec.ResponseWriter }
