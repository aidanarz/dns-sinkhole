// Command sinkhole is a Pi-hole-style DNS server: it blocks malware, tracker,
// and C2 domains from community blocklists while forwarding everything else to
// upstream resolvers, with a SQLite query log and a live web dashboard.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dns-sinkhole/internal/blocklist"
	"dns-sinkhole/internal/cache"
	"dns-sinkhole/internal/config"
	"dns-sinkhole/internal/dnsserver"
	"dns-sinkhole/internal/store"
	"dns-sinkhole/internal/web"
)

func main() {
	cfgPath := flag.String("config", "config.yaml", "path to config file")
	listsDir := flag.String("lists-dir", "lists", "directory for cached blocklist files")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	// Block engine + overrides.
	engine := blocklist.New()
	engine.SetWhitelist(cfg.Whitelist)
	engine.SetBlacklist(cfg.Blacklist)
	applyRegex(engine, cfg)

	// Blocklist updater.
	updater, err := newUpdater(engine, *listsDir, cfg)
	if err != nil {
		log.Fatalf("updater: %v", err)
	}

	// Warm start: rebuild from on-disk cache instantly (no network), so DNS is
	// served immediately even with large lists. Then refresh in the background.
	if err := updater.LoadCached(); err != nil {
		log.Printf("initial blocklist load: %v", err)
	}
	go func() {
		if err := updater.Update(context.Background(), cfg.Blocklists.UpdateOnStart); err != nil {
			log.Printf("startup refresh: %v", err)
		}
	}()

	// Query log store.
	st, err := store.Open(cfg.Logging.Database)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

	// DNS response cache.
	var dnsCache *cache.Cache
	if cfg.Cache.Enabled {
		dnsCache = cache.New(cfg.Cache.MaxEntries, cfg.Cache.MinTTL, cfg.Cache.MaxTTL)
	}

	// DNS server.
	srv := dnsserver.New(dnsserver.Options{
		Listen:          cfg.DNS.Listen,
		Upstreams:       cfg.DNS.Upstreams,
		BlockMode:       blockMode(cfg.DNS.BlockMode),
		UpstreamTimeout: cfg.DNS.UpstreamTimeout,
		CacheEnabled:    cfg.Cache.Enabled,
	}, engine, dnsCache, st)

	go func() {
		if err := srv.ListenAndServe(); err != nil {
			log.Fatalf("dns server: %v", err)
		}
	}()

	// Web dashboard.
	var webSrv *web.Server
	if cfg.Web.Enabled {
		webSrv = web.New(cfg.Web.Listen, st, engine, dnsCache, updater)
		go func() {
			if err := webSrv.ListenAndServe(); err != nil {
				log.Printf("web server stopped: %v", err)
			}
		}()
	}

	// Background scheduler: periodic blocklist refresh + log pruning.
	stopSched := make(chan struct{})
	go scheduler(updater, st, cfg, stopSched)

	log.Println("sinkhole: running. Ctrl-C to stop.")

	// Graceful shutdown.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Println("sinkhole: shutting down…")
	close(stopSched)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	if webSrv != nil {
		webSrv.Shutdown(ctx)
	}
}

func scheduler(u *blocklist.Updater, st *store.Store, cfg *config.Config, stop <-chan struct{}) {
	updateTick := time.NewTicker(cfg.Blocklists.UpdateInterval)
	pruneTick := time.NewTicker(1 * time.Hour)
	defer updateTick.Stop()
	defer pruneTick.Stop()

	for {
		select {
		case <-stop:
			return
		case <-updateTick.C:
			if err := u.Update(context.Background(), true); err != nil {
				log.Printf("scheduled update: %v", err)
			}
		case <-pruneTick.C:
			if err := st.Prune(cfg.Logging.Retention); err != nil {
				log.Printf("prune: %v", err)
			}
		}
	}
}

func newUpdater(engine *blocklist.Engine, dir string, cfg *config.Config) (*blocklist.Updater, error) {
	sources := make([]blocklist.Source, len(cfg.Blocklists.Sources))
	for i, s := range cfg.Blocklists.Sources {
		sources[i] = blocklist.Source{
			Name: s.Name, URL: s.URL, Enabled: s.Enabled, Format: s.Format,
		}
	}
	return blocklist.NewUpdater(engine, dir, sources)
}

func applyRegex(engine *blocklist.Engine, cfg *config.Config) {
	rules := make([]struct {
		Pattern string
		Allow   bool
	}, len(cfg.RegexRules))
	for i, r := range cfg.RegexRules {
		rules[i].Pattern = r.Pattern
		rules[i].Allow = r.Action == "allow"
	}
	if errs := engine.SetRegexRules(rules); len(errs) > 0 {
		for _, e := range errs {
			log.Printf("regex rule skipped: %v", e)
		}
	}
}

func blockMode(s string) dnsserver.BlockMode {
	if s == "nxdomain" {
		return dnsserver.BlockNXDOMAIN
	}
	return dnsserver.BlockZero
}
