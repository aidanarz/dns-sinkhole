// Package cache is a TTL-aware DNS response cache keyed by question.
package cache

import (
	"sync"
	"time"

	"github.com/miekg/dns"
)

type entry struct {
	msg     *dns.Msg
	expires time.Time
	// stored original min TTL so we can rewrite remaining TTL on read.
	insertedTTL uint32
	insertedAt  time.Time
}

// Cache stores upstream answers and honours TTLs. Safe for concurrent use.
type Cache struct {
	mu      sync.RWMutex
	entries map[string]entry
	max     int
	maxTTL  uint32
	minTTL  uint32

	hits   uint64
	misses uint64
}

// New returns a cache holding up to maxEntries items, clamping TTLs to
// [minTTL, maxTTL] seconds (0 maxTTL disables the upper clamp).
func New(maxEntries int, minTTL, maxTTL uint32) *Cache {
	return &Cache{
		entries: make(map[string]entry),
		max:     maxEntries,
		minTTL:  minTTL,
		maxTTL:  maxTTL,
	}
}

// key identifies a cacheable question: name + type + class.
func key(q dns.Question) string {
	return q.Name + "|" + dns.TypeToString[q.Qtype] + "|" + dns.ClassToString[q.Qclass]
}

// Get returns a copy of the cached response for the query, with TTLs decremented
// by elapsed time. ok is false on miss or expiry.
func (c *Cache) Get(req *dns.Msg) (*dns.Msg, bool) {
	if len(req.Question) == 0 {
		return nil, false
	}
	k := key(req.Question[0])

	c.mu.RLock()
	e, found := c.entries[k]
	c.mu.RUnlock()

	if !found || time.Now().After(e.expires) {
		c.mu.Lock()
		c.misses++
		if found {
			delete(c.entries, k) // expired
		}
		c.mu.Unlock()
		return nil, false
	}

	c.mu.Lock()
	c.hits++
	c.mu.Unlock()

	resp := e.msg.Copy()
	resp.Id = req.Id
	// Decrement TTLs by how long the entry has lived.
	elapsed := uint32(time.Since(e.insertedAt).Seconds())
	adjustTTL(resp, elapsed)
	return resp, true
}

// Set stores resp for its question, deriving expiry from the smallest record TTL.
func (c *Cache) Set(resp *dns.Msg) {
	if len(resp.Question) == 0 || resp.Rcode != dns.RcodeSuccess {
		return
	}
	ttl := minTTLOf(resp)
	if ttl == 0 {
		return // nothing cacheable
	}
	if ttl < c.minTTL {
		ttl = c.minTTL
	}
	if c.maxTTL > 0 && ttl > c.maxTTL {
		ttl = c.maxTTL
	}

	k := key(resp.Question[0])
	stored := resp.Copy()
	// Normalize stored record TTLs to the clamped value so reads (which only
	// subtract elapsed time) reflect the clamp.
	setTTL(stored, ttl)

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.max {
		c.evictLocked()
	}
	c.entries[k] = entry{
		msg:         stored,
		expires:     time.Now().Add(time.Duration(ttl) * time.Second),
		insertedTTL: ttl,
		insertedAt:  time.Now(),
	}
}

// evictLocked removes expired entries; if none expired, drops an arbitrary one.
// Caller must hold the write lock.
func (c *Cache) evictLocked() {
	now := time.Now()
	for k, e := range c.entries {
		if now.After(e.expires) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < c.max {
		return
	}
	for k := range c.entries { // still full: drop one
		delete(c.entries, k)
		return
	}
}

// minTTLOf returns the smallest TTL across all answer/authority records.
func minTTLOf(m *dns.Msg) uint32 {
	var min uint32
	first := true
	for _, rr := range m.Answer {
		if first || rr.Header().Ttl < min {
			min, first = rr.Header().Ttl, false
		}
	}
	if first {
		for _, rr := range m.Ns {
			if first || rr.Header().Ttl < min {
				min, first = rr.Header().Ttl, false
			}
		}
	}
	return min
}

// setTTL sets every record TTL to ttl.
func setTTL(m *dns.Msg, ttl uint32) {
	for _, rr := range m.Answer {
		rr.Header().Ttl = ttl
	}
	for _, rr := range m.Ns {
		rr.Header().Ttl = ttl
	}
	for _, rr := range m.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			rr.Header().Ttl = ttl
		}
	}
}

// adjustTTL subtracts elapsed seconds from every record TTL (floor 1).
func adjustTTL(m *dns.Msg, elapsed uint32) {
	fix := func(rrs []dns.RR) {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Ttl > elapsed {
				h.Ttl -= elapsed
			} else {
				h.Ttl = 1
			}
		}
	}
	fix(m.Answer)
	fix(m.Ns)
	fix(m.Extra)
}

// Stats returns cache size and hit/miss counters.
func (c *Cache) Stats() (size int, hits, misses uint64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries), c.hits, c.misses
}

// Flush empties the cache.
func (c *Cache) Flush() {
	c.mu.Lock()
	c.entries = make(map[string]entry)
	c.mu.Unlock()
}
