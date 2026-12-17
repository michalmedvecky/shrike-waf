package server

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// Failed enrolments per source address (C10, "Limits"): a bucket of 10,
// refilled at 1 per 6 s.
const (
	failBurst  = 10
	failRefill = 6 * time.Second
	// maxSources bounds the limiter's memory. Past it, after dropping full
	// buckets, new sources share one bucket.
	maxSources = 1 << 16
)

const overflow = "overflow"

type bucket struct {
	tokens float64
	at     time.Time
}

// limiter counts failures per source; a source without a bucket has a
// full one.
type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

func newLimiter() *limiter { return &limiter{buckets: map[string]*bucket{}} }

func refill(b *bucket, now time.Time) {
	if now.After(b.at) {
		b.tokens += float64(now.Sub(b.at)) / float64(failRefill)
		if b.tokens > failBurst {
			b.tokens = failBurst
		}
		b.at = now
	}
}

// wait is how long source must wait for one token; 0 when it has one.
func (l *limiter) wait(source string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[source]
	if !ok {
		if b, ok = l.buckets[overflow]; !ok || len(l.buckets) < maxSources-1 {
			return 0
		}
	}
	refill(b, now)
	if b.tokens >= 1 {
		return 0
	}
	return time.Duration((1 - b.tokens) * float64(failRefill))
}

// fail takes one token from source's bucket.
func (l *limiter) fail(source string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[source]
	if !ok {
		if len(l.buckets) >= maxSources {
			for k, v := range l.buckets {
				if refill(v, now); v.tokens >= failBurst {
					delete(l.buckets, k)
				}
			}
		}
		if len(l.buckets) >= maxSources-1 { // one place kept for overflow
			source = overflow
		}
		if b, ok = l.buckets[source]; !ok {
			b = &bucket{tokens: failBurst, at: now}
			l.buckets[source] = b
		}
	}
	refill(b, now)
	b.tokens--
}

// sourceAddr is the TCP peer's address; IPv6 addresses count per /64, the
// usual allocation to one host or site. No forwarding header is trusted.
func sourceAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if ip.To4() != nil {
		return ip.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}
