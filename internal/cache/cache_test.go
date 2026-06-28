package cache

import (
	"testing"

	"github.com/miekg/dns"
)

func answer(name string, ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.Response = true
	m.Rcode = dns.RcodeSuccess
	m.Answer = append(m.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   []byte{1, 2, 3, 4},
	})
	return m
}

func TestCacheHitMiss(t *testing.T) {
	c := New(10, 0, 0)
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)

	if _, ok := c.Get(req); ok {
		t.Fatal("expected miss on empty cache")
	}
	c.Set(answer("example.com", 300))
	resp, ok := c.Get(req)
	if !ok {
		t.Fatal("expected hit after Set")
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	_, hits, misses := c.Stats()
	if hits != 1 || misses != 1 {
		t.Errorf("hits=%d misses=%d, want 1/1", hits, misses)
	}
}

func TestCacheTTLClamp(t *testing.T) {
	c := New(10, 60, 120) // min 60, max 120
	c.Set(answer("low.com", 5))
	c.Set(answer("high.com", 9999))

	low := new(dns.Msg)
	low.SetQuestion("low.com.", dns.TypeA)
	r, _ := c.Get(low)
	if r.Answer[0].Header().Ttl < 59 {
		t.Errorf("min ttl not applied: %d", r.Answer[0].Header().Ttl)
	}

	high := new(dns.Msg)
	high.SetQuestion("high.com.", dns.TypeA)
	r, _ = c.Get(high)
	if r.Answer[0].Header().Ttl > 120 {
		t.Errorf("max ttl not applied: %d", r.Answer[0].Header().Ttl)
	}
}
