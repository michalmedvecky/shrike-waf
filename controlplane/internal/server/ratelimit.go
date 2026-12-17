package server

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// Failed enrolments, and rejected link credentials, per source address
// (C10, "Limits" and Transport rule 6): a bucket of 10, refilled at 1 per
// 6 s, shared by both.
const (
	failBurst  = 10
	failRefill = 6 * time.Second
	// maxSources bounds the limiter's memory. Past it, after dropping full
	// buckets, new sources share one bucket.
	maxSources = 1 << 16
)

const overflow = "overflow"

type bucket struct {
	tokens float64 // never below 0
	at     time.Time
}

// limiter counts failures per source; a source without a bucket has a
// full one. Each request reserves a token before it runs (take) and gets
// it back if it did not fail (refund), so concurrent requests can never
// take more than the bucket holds.
type limiter struct {
	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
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

// take reserves one token for a request from source. It returns the
// bucket's key, to refund, or how long to wait when the bucket is empty.
func (l *limiter) take(source string, now time.Time) (string, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := source
	b, ok := l.buckets[key]
	if !ok {
		// Drop full buckets when the map is full, at most once per refill
		// period: a scan finds nothing new sooner, and it holds the lock.
		if len(l.buckets) >= maxSources-1 && now.Sub(l.lastSweep) >= failRefill {
			l.lastSweep = now
			for k, v := range l.buckets {
				if refill(v, now); v.tokens >= failBurst {
					delete(l.buckets, k)
				}
			}
		}
		if len(l.buckets) >= maxSources-1 { // one place kept for overflow
			key = overflow
		}
		if b, ok = l.buckets[key]; !ok {
			b = &bucket{tokens: failBurst, at: now}
			l.buckets[key] = b
		}
	}
	refill(b, now)
	if b.tokens < 1 {
		return "", time.Duration((1 - b.tokens) * float64(failRefill))
	}
	b.tokens--
	return key, 0
}

// wait reports how long source must wait before its next failure may be
// tried (0: not limited), without taking a token. take charges a failure.
func (l *limiter) wait(source string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[source]
	if !ok {
		if len(l.buckets) < maxSources-1 {
			return 0
		}
		if b, ok = l.buckets[overflow]; !ok {
			return 0
		}
	}
	refill(b, now)
	if b.tokens < 1 {
		return time.Duration((1 - b.tokens) * float64(failRefill))
	}
	return 0
}

// refund returns the token take reserved under key, for a request that
// did not fail.
func (l *limiter) refund(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.buckets[key]; ok {
		refill(b, now)
		b.tokens = min(b.tokens+1, failBurst)
	}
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
