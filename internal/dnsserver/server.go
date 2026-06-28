// Package dnsserver implements the DNS listener: it parses queries, applies
// block decisions, serves cached answers, and forwards allowed queries to
// upstream resolvers over a pooled client.
package dnsserver

import (
	"context"
	"log"
	"net"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"dns-sinkhole/internal/blocklist"
	"dns-sinkhole/internal/cache"
	"dns-sinkhole/internal/store"
)

// BlockMode selects how blocked queries are answered.
type BlockMode int

const (
	// BlockZero answers A->0.0.0.0 and AAAA->:: (other types get an empty NOERROR).
	BlockZero BlockMode = iota
	// BlockNXDOMAIN answers with NXDOMAIN.
	BlockNXDOMAIN
)

// Options configures the server.
type Options struct {
	Listen          string
	Upstreams       []string
	BlockMode       BlockMode
	UpstreamTimeout time.Duration
	CacheEnabled    bool
}

// Server ties together the block engine, cache, upstream client, and query log.
type Server struct {
	opts   Options
	engine *blocklist.Engine
	cache  *cache.Cache
	store  *store.Store

	udp *dns.Server
	tcp *dns.Server

	// round-robin index over upstreams.
	rr uint32
	// reusable client; miekg/dns clients are safe for concurrent Exchange.
	udpClient *dns.Client
	tcpClient *dns.Client
}

// New builds a server. cache may be nil to disable caching.
func New(opts Options, engine *blocklist.Engine, c *cache.Cache, st *store.Store) *Server {
	return &Server{
		opts:      opts,
		engine:    engine,
		cache:     c,
		store:     st,
		udpClient: &dns.Client{Net: "udp", Timeout: opts.UpstreamTimeout},
		tcpClient: &dns.Client{Net: "tcp", Timeout: opts.UpstreamTimeout},
	}
}

// ListenAndServe starts UDP and TCP listeners and blocks until one fails.
func (s *Server) ListenAndServe() error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handle)

	s.udp = &dns.Server{Addr: s.opts.Listen, Net: "udp", Handler: mux}
	s.tcp = &dns.Server{Addr: s.opts.Listen, Net: "tcp", Handler: mux}

	errc := make(chan error, 2)
	go func() { errc <- s.udp.ListenAndServe() }()
	go func() { errc <- s.tcp.ListenAndServe() }()
	log.Printf("dns: listening on %s (udp+tcp)", s.opts.Listen)
	return <-errc
}

// Shutdown stops both listeners.
func (s *Server) Shutdown(ctx context.Context) {
	if s.udp != nil {
		s.udp.ShutdownContext(ctx)
	}
	if s.tcp != nil {
		s.tcp.ShutdownContext(ctx)
	}
}

func (s *Server) handle(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) == 0 {
		s.refuse(w, req)
		return
	}
	q := req.Question[0]
	domain := q.Name
	clientIP := clientIP(w.RemoteAddr())
	qtype := dns.TypeToString[q.Qtype]

	entry := store.QueryLog{
		Time:     time.Now(),
		ClientIP: clientIP,
		Domain:   trimDot(domain),
		QType:    qtype,
	}

	// 1. Block decision.
	res := s.engine.Lookup(domain)
	if res.Decision == blocklist.Block {
		s.writeBlocked(w, req)
		entry.Status = store.StatusBlocked
		entry.Reason = res.Reason
		entry.List = res.List
		s.log(entry)
		return
	}

	// 2. Cache.
	if s.cache != nil {
		if cached, ok := s.cache.Get(req); ok {
			cached.Id = req.Id
			w.WriteMsg(cached)
			entry.Status = store.StatusCached
			entry.Reason = res.Reason
			s.log(entry)
			return
		}
	}

	// 3. Forward upstream.
	start := time.Now()
	resp, err := s.forward(req, isTCP(w))
	elapsed := time.Since(start)
	if err != nil || resp == nil {
		s.servfail(w, req)
		entry.Status = store.StatusError
		entry.Reason = res.Reason
		entry.UpstreamMS = elapsed.Milliseconds()
		s.log(entry)
		return
	}

	if s.cache != nil {
		s.cache.Set(resp)
	}
	resp.Id = req.Id
	w.WriteMsg(resp)

	entry.Status = store.StatusAllowed
	entry.Reason = res.Reason
	entry.UpstreamMS = elapsed.Milliseconds()
	s.log(entry)
}

// forward sends req to upstreams, trying each in round-robin order until one
// answers. TCP queries use the TCP client to preserve large responses.
func (s *Server) forward(req *dns.Msg, tcp bool) (*dns.Msg, error) {
	client := s.udpClient
	if tcp {
		client = s.tcpClient
	}
	n := len(s.opts.Upstreams)
	start := int(atomic.AddUint32(&s.rr, 1)) % n

	var lastErr error
	for i := 0; i < n; i++ {
		up := s.opts.Upstreams[(start+i)%n]
		resp, _, err := client.Exchange(req, up)
		if err == nil && resp != nil {
			// UDP truncation: retry over TCP.
			if resp.Truncated && !tcp {
				if tr, _, terr := s.tcpClient.Exchange(req, up); terr == nil && tr != nil {
					return tr, nil
				}
			}
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// writeBlocked builds and sends the sinkhole answer.
func (s *Server) writeBlocked(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true

	if s.opts.BlockMode == BlockNXDOMAIN {
		m.Rcode = dns.RcodeNameError
		w.WriteMsg(m)
		return
	}

	q := req.Question[0]
	switch q.Qtype {
	case dns.TypeA:
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(0, 0, 0, 0),
		})
	case dns.TypeAAAA:
		m.Answer = append(m.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: net.IPv6zero,
		})
	default:
		// CNAME/MX/TXT/etc: empty NOERROR answer (domain exists, no data).
	}
	w.WriteMsg(m)
}

func (s *Server) servfail(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeServerFailure)
	w.WriteMsg(m)
}

func (s *Server) refuse(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeRefused)
	w.WriteMsg(m)
}

func (s *Server) log(e store.QueryLog) {
	if s.store != nil {
		s.store.Log(e)
	}
}

func clientIP(addr net.Addr) string {
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return host
	}
	return addr.String()
}

func isTCP(w dns.ResponseWriter) bool {
	_, ok := w.RemoteAddr().(*net.TCPAddr)
	return ok
}

func trimDot(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' {
		return s[:len(s)-1]
	}
	return s
}
