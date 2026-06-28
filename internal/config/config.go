// Package config loads and validates the YAML configuration file.
package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root configuration structure.
type Config struct {
	DNS        DNSConfig       `yaml:"dns"`
	Cache      CacheConfig     `yaml:"cache"`
	Blocklists BlocklistConfig `yaml:"blocklists"`
	Whitelist  []string        `yaml:"whitelist"`
	Blacklist  []string        `yaml:"blacklist"`
	RegexRules []RegexRule     `yaml:"regex_rules"`
	Logging    LoggingConfig   `yaml:"logging"`
	Web        WebConfig       `yaml:"web"`
}

// DNSConfig controls the DNS listener and upstream forwarding.
type DNSConfig struct {
	Listen          string        `yaml:"listen"`
	Upstreams       []string      `yaml:"upstreams"`
	BlockMode       string        `yaml:"block_mode"`
	UpstreamTimeout time.Duration `yaml:"upstream_timeout"`
}

// CacheConfig controls the DNS response cache.
type CacheConfig struct {
	Enabled    bool `yaml:"enabled"`
	MaxEntries int  `yaml:"max_entries"`
	MaxTTL     uint32 `yaml:"max_ttl"`
	MinTTL     uint32 `yaml:"min_ttl"`
}

// BlocklistConfig controls blocklist sources and update scheduling.
type BlocklistConfig struct {
	UpdateInterval time.Duration    `yaml:"update_interval"`
	UpdateOnStart  bool             `yaml:"update_on_start"`
	Sources        []BlocklistSource `yaml:"sources"`
}

// BlocklistSource is a single downloadable blocklist.
type BlocklistSource struct {
	Name    string `yaml:"name"`
	URL     string `yaml:"url"`
	Enabled bool   `yaml:"enabled"`
	// Format is "hosts" (0.0.0.0 domain.com) or "domains" (one domain per line).
	Format string `yaml:"format"`
}

// RegexRule is a regex-based override. Action is "block" or "allow".
type RegexRule struct {
	Pattern string `yaml:"pattern"`
	Action  string `yaml:"action"`
}

// LoggingConfig controls the SQLite query log.
type LoggingConfig struct {
	Database  string        `yaml:"database"`
	Retention time.Duration `yaml:"retention"`
}

// WebConfig controls the dashboard HTTP server.
type WebConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
}

// Load reads and parses the config file at path, applying defaults.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.DNS.Listen == "" {
		c.DNS.Listen = "0.0.0.0:53"
	}
	if len(c.DNS.Upstreams) == 0 {
		c.DNS.Upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if c.DNS.BlockMode == "" {
		c.DNS.BlockMode = "zero"
	}
	if c.DNS.UpstreamTimeout == 0 {
		c.DNS.UpstreamTimeout = 4 * time.Second
	}
	if c.Cache.MaxEntries == 0 {
		c.Cache.MaxEntries = 50000
	}
	if c.Blocklists.UpdateInterval == 0 {
		c.Blocklists.UpdateInterval = 24 * time.Hour
	}
	if c.Logging.Database == "" {
		c.Logging.Database = "sinkhole.db"
	}
	if c.Web.Listen == "" {
		c.Web.Listen = "0.0.0.0:8080"
	}
}

func (c *Config) validate() error {
	switch c.DNS.BlockMode {
	case "zero", "nxdomain":
	default:
		return fmt.Errorf("dns.block_mode must be 'zero' or 'nxdomain', got %q", c.DNS.BlockMode)
	}
	for _, r := range c.RegexRules {
		if r.Action != "block" && r.Action != "allow" {
			return fmt.Errorf("regex rule %q: action must be 'block' or 'allow'", r.Pattern)
		}
	}
	return nil
}
