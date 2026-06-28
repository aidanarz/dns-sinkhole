package blocklist

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Source describes one downloadable blocklist.
type Source struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Enabled bool   `json:"enabled"`
	Format  string `json:"format"` // "hosts" or "domains"
}

// Updater downloads sources, caches them on disk, and rebuilds the engine's
// blocked set. Disk cache lets the sinkhole start instantly with the last lists
// even when offline.
type Updater struct {
	engine   *Engine
	cacheDir string
	client   *http.Client

	mu       sync.Mutex
	sources  []Source
	lastSync time.Time
}

// NewUpdater creates an updater that stores downloaded lists in cacheDir.
func NewUpdater(engine *Engine, cacheDir string, sources []Source) (*Updater, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("create cache dir: %w", err)
	}
	return &Updater{
		engine:   engine,
		cacheDir: cacheDir,
		sources:  sources,
		client:   &http.Client{Timeout: 60 * time.Second},
	}, nil
}

// SetSources replaces the source list (used when the dashboard toggles lists).
func (u *Updater) SetSources(sources []Source) {
	u.mu.Lock()
	u.sources = sources
	u.mu.Unlock()
}

// Sources returns a copy of the current sources.
func (u *Updater) Sources() []Source {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]Source, len(u.sources))
	copy(out, u.sources)
	return out
}

// LastSync reports the last successful rebuild time.
func (u *Updater) LastSync() time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.lastSync
}

func (u *Updater) cachePath(s Source) string {
	sum := sha256.Sum256([]byte(s.URL))
	return filepath.Join(u.cacheDir, hex.EncodeToString(sum[:8])+".list")
}

// Update downloads every enabled source (refreshing the disk cache), then
// rebuilds the in-memory blocked set from all cached lists. If download fails
// for a source, the previously cached copy is reused.
func (u *Updater) Update(ctx context.Context, forceDownload bool) error {
	u.mu.Lock()
	sources := make([]Source, len(u.sources))
	copy(sources, u.sources)
	u.mu.Unlock()

	for _, s := range sources {
		if !s.Enabled {
			continue
		}
		path := u.cachePath(s)
		stale := forceDownload
		if !stale {
			if fi, err := os.Stat(path); err != nil || time.Since(fi.ModTime()) > 12*time.Hour {
				stale = true
			}
		}
		if stale {
			if err := u.download(ctx, s, path); err != nil {
				log.Printf("blocklist: download %q failed (%v); using cached copy if any", s.Name, err)
			}
		}
	}

	return u.rebuild(sources)
}

// LoadCached rebuilds the in-memory blocked set from on-disk cached lists only,
// without any network access. Used at startup for an instant warm start; a fresh
// download can then run in the background.
func (u *Updater) LoadCached() error {
	u.mu.Lock()
	sources := make([]Source, len(u.sources))
	copy(sources, u.sources)
	u.mu.Unlock()
	return u.rebuild(sources)
}

func (u *Updater) download(ctx context.Context, s Source, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "dns-sinkhole/1.0")
	resp, err := u.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %s", resp.Status)
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	f.Close()
	return os.Rename(tmp, path) // atomic replace
}

// rebuild reads every enabled source's cached file, parses + dedups domains, and
// swaps the result into the engine.
func (u *Updater) rebuild(sources []Source) error {
	blocked := make(map[string]string)
	counts := make(map[string]int)

	for _, s := range sources {
		if !s.Enabled {
			continue
		}
		f, err := os.Open(u.cachePath(s))
		if err != nil {
			continue // never downloaded successfully
		}
		n := parseInto(f, s, blocked, counts)
		f.Close()
		log.Printf("blocklist: %q -> %d domains", s.Name, n)
	}

	u.engine.ReplaceBlocked(blocked, counts)
	u.mu.Lock()
	u.lastSync = time.Now()
	u.mu.Unlock()
	log.Printf("blocklist: rebuilt, %d unique blocked domains", len(blocked))
	return nil
}

// parseInto parses one list into blocked, counting new (deduplicated) additions
// against the source name. Returns count of new domains attributed to s.
func parseInto(r io.Reader, s Source, blocked map[string]string, counts map[string]int) int {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	added := 0
	for sc.Scan() {
		domain := parseLine(sc.Text(), s.Format)
		if domain == "" {
			continue
		}
		if _, exists := blocked[domain]; exists {
			continue // dedup across lists; first list wins attribution
		}
		blocked[domain] = s.Name
		counts[s.Name]++
		added++
	}
	return added
}

// parseLine extracts a domain from one line of a hosts- or domains-format list.
// Returns "" for comments, blanks, and non-domain noise.
func parseLine(line, format string) string {
	// Strip inline comments.
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	fields := strings.Fields(line)

	var domain string
	switch format {
	case "hosts":
		// "0.0.0.0 domain" or "127.0.0.1 domain"; ignore lines without an IP prefix.
		if len(fields) < 2 {
			return ""
		}
		switch fields[0] {
		case "0.0.0.0", "127.0.0.1", "::", "::1":
			domain = fields[1]
		default:
			return ""
		}
	default: // "domains"
		domain = fields[0]
	}

	domain = normalize(domain)
	// Skip localhost and obviously invalid entries.
	if domain == "" || domain == "localhost" || !strings.Contains(domain, ".") {
		return ""
	}
	return domain
}
