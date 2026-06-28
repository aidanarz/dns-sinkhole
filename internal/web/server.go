// Package web serves the dashboard: a JSON API plus an embedded single-page UI.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"time"

	"dns-sinkhole/internal/blocklist"
	"dns-sinkhole/internal/cache"
	"dns-sinkhole/internal/store"
)

//go:embed static/*
var staticFS embed.FS

// Updater is the subset of the blocklist updater the dashboard needs.
type Updater interface {
	Sources() []blocklist.Source
	SetSources([]blocklist.Source)
	Update(ctx context.Context, forceDownload bool) error
	LastSync() time.Time
}

// Server is the dashboard HTTP server.
type Server struct {
	addr    string
	store   *store.Store
	engine  *blocklist.Engine
	cache   *cache.Cache
	updater Updater
	srv     *http.Server
}

// New constructs the dashboard server.
func New(addr string, st *store.Store, engine *blocklist.Engine, c *cache.Cache, up Updater) *Server {
	return &Server{addr: addr, store: st, engine: engine, cache: c, updater: up}
}

// ListenAndServe starts the HTTP server (blocks).
func (s *Server) ListenAndServe() error {
	mux := http.NewServeMux()

	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/", http.FileServer(http.FS(sub)))

	mux.HandleFunc("/api/summary", s.handleSummary)
	mux.HandleFunc("/api/top-blocked", s.handleTopBlocked)
	mux.HandleFunc("/api/top-allowed", s.handleTopAllowed)
	mux.HandleFunc("/api/clients", s.handleClients)
	mux.HandleFunc("/api/timeline", s.handleTimeline)
	mux.HandleFunc("/api/recent", s.handleRecent)
	mux.HandleFunc("/api/lists", s.handleLists)
	mux.HandleFunc("/api/lists/toggle", s.handleListToggle)
	mux.HandleFunc("/api/lists/update", s.handleListUpdate)
	mux.HandleFunc("/api/check", s.handleCheck)

	s.srv = &http.Server{Addr: s.addr, Handler: logRequests(mux)}
	log.Printf("web: dashboard on http://%s", s.addr)
	return s.srv.ListenAndServe()
}

// Shutdown gracefully stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) {
	if s.srv != nil {
		s.srv.Shutdown(ctx)
	}
}

// window parses ?window=24h, defaulting to 24h.
func window(r *http.Request) time.Duration {
	if v := r.URL.Query().Get("window"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return 24 * time.Hour
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.store.Summary(r.Context(), window(r))
	if err != nil {
		httpError(w, err)
		return
	}
	total, perList := s.engine.Stats()
	size, hits, misses := 0, uint64(0), uint64(0)
	if s.cache != nil {
		size, hits, misses = s.cache.Stats()
	}
	writeJSON(w, map[string]any{
		"summary":         sum,
		"domains_blocked": total,
		"lists":           len(perList),
		"cache_size":      size,
		"cache_hits":      hits,
		"cache_misses":    misses,
		"last_sync":       s.updater.LastSync(),
	})
}

func (s *Server) handleTopBlocked(w http.ResponseWriter, r *http.Request) {
	d, err := s.store.TopDomains(r.Context(), window(r), true, 15)
	respond(w, d, err)
}

func (s *Server) handleTopAllowed(w http.ResponseWriter, r *http.Request) {
	d, err := s.store.TopDomains(r.Context(), window(r), false, 15)
	respond(w, d, err)
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	c, err := s.store.TopClients(r.Context(), window(r), 20)
	respond(w, c, err)
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	win := window(r)
	bucket := win / 48
	if bucket < time.Minute {
		bucket = time.Minute
	}
	t, err := s.store.Timeline(r.Context(), win, bucket)
	respond(w, t, err)
}

func (s *Server) handleRecent(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.Recent(r.Context(), 100)
	respond(w, rows, err)
}

// listView is a blocklist source plus its live block count.
type listView struct {
	blocklist.Source
	Count int `json:"count"`
}

func (s *Server) handleLists(w http.ResponseWriter, r *http.Request) {
	_, perList := s.engine.Stats()
	srcs := s.updater.Sources()
	out := make([]listView, len(srcs))
	for i, src := range srcs {
		out[i] = listView{Source: src, Count: perList[src.Name]}
	}
	writeJSON(w, out)
}

func (s *Server) handleListToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		httpError(w, err)
		return
	}
	srcs := s.updater.Sources()
	for i := range srcs {
		if srcs[i].Name == body.Name {
			srcs[i].Enabled = body.Enabled
		}
	}
	s.updater.SetSources(srcs)
	// Rebuild in background so the toggle reflects immediately.
	go s.updater.Update(context.Background(), false)
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *Server) handleListUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	go func() {
		if err := s.updater.Update(context.Background(), true); err != nil {
			log.Printf("web: forced update failed: %v", err)
		}
	}()
	writeJSON(w, map[string]string{"status": "updating"})
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")
	if domain == "" {
		http.Error(w, "domain required", http.StatusBadRequest)
		return
	}
	res := s.engine.Lookup(domain)
	writeJSON(w, map[string]any{
		"domain":   domain,
		"blocked":  res.Decision == blocklist.Block,
		"reason":   res.Reason,
		"list":     res.List,
	})
}

// --- helpers ---

func respond(w http.ResponseWriter, data any, err error) {
	if err != nil {
		httpError(w, err)
		return
	}
	writeJSON(w, data)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}
