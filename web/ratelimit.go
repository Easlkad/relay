package web

import (
	"crypto/sha256"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// limiter allows Limit.Max posts per Limit.Window for each client, over a
// sliding window. Keys are hashes of client IPs: no IP is kept, not even in
// memory, and none is logged. A nil limiter allows everything.
type limiter struct {
	limit  Limit
	mu     sync.Mutex
	events map[[16]byte][]time.Time
	now    func() time.Time
}

func newLimiter(l Limit) *limiter {
	if l.Max <= 0 || l.Window <= 0 {
		return nil
	}
	return &limiter{limit: l, events: map[[16]byte][]time.Time{}, now: time.Now}
}

// Allow records a post from ip and reports whether it is within the limit.
func (l *limiter) Allow(ip string) bool {
	if l == nil {
		return true
	}
	sum := sha256.Sum256([]byte(ip))
	var key [16]byte
	copy(key[:], sum[:])
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-l.limit.Window)
	// Keep the map small: drop keys whose posts have all expired.
	if len(l.events) > 10000 {
		for k, ev := range l.events {
			if len(ev) == 0 || !ev[len(ev)-1].After(cutoff) {
				delete(l.events, k)
			}
		}
	}
	ev := l.events[key]
	i := 0
	for i < len(ev) && !ev[i].After(cutoff) {
		i++
	}
	ev = ev[i:]
	if len(ev) >= l.limit.Max {
		l.events[key] = ev
		return false
	}
	l.events[key] = append(ev, now)
	return true
}

// clientIP returns the visitor's IP. Behind Cloudflare and Traefik the
// socket peer is the proxy, so header names the header the edge sets. It
// must only be trusted when every request comes through that edge.
func clientIP(r *http.Request, header string) string {
	if header != "" {
		if v := strings.TrimSpace(r.Header.Get(header)); v != "" {
			if i := strings.IndexByte(v, ','); i >= 0 {
				v = strings.TrimSpace(v[:i])
			}
			return v
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
