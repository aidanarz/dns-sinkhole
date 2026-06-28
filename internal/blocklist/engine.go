// Package blocklist downloads, parses, and serves domain block decisions.
//
// Lookups combine several layers, evaluated in priority order:
//  1. regex allow rules   -> ALLOW (always wins)
//  2. whitelist           -> ALLOW
//  3. regex block rules   -> BLOCK
//  4. blacklist           -> BLOCK
//  5. community blocklists -> BLOCK
//  6. default             -> ALLOW
//
// Exact and wildcard domains are stored in a reversed-label set giving O(labels)
// lookups that also match parent-domain wildcards (a block on example.com blocks
// any sub.example.com).
package blocklist

import (
	"regexp"
	"strings"
	"sync"
)

// Decision is the outcome of a domain lookup.
type Decision int

const (
	// Allow means the query should be forwarded upstream.
	Allow Decision = iota
	// Block means the query should be sinkholed.
	Block
)

// Result describes why a domain was allowed or blocked.
type Result struct {
	Decision Decision
	// Reason is a short human label, e.g. "whitelist", "regex", "blacklist".
	Reason string
	// List is the name of the blocklist source that matched (community blocks only).
	List string
}

// compiledRegex pairs a regexp with its action.
type compiledRegex struct {
	re    *regexp.Regexp
	allow bool
}

// Engine holds all block/allow state and answers lookups. Safe for concurrent use.
type Engine struct {
	mu sync.RWMutex

	// blocked maps a normalized domain -> source list name. Implicitly wildcard:
	// a stored domain blocks itself and all subdomains.
	blocked map[string]string
	// whitelist domains (exact + wildcard via reversed-label semantics).
	whitelist map[string]struct{}
	// blacklist user domains -> always "blacklist".
	blacklist map[string]struct{}
	regexes   []compiledRegex

	// counts per list name, for the dashboard.
	counts map[string]int
}

// New returns an empty engine.
func New() *Engine {
	return &Engine{
		blocked:   make(map[string]string),
		whitelist: make(map[string]struct{}),
		blacklist: make(map[string]struct{}),
		counts:    make(map[string]int),
	}
}

// normalize lowercases and strips a trailing dot and leading "*.".
func normalize(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.TrimSuffix(domain, ".")
	domain = strings.TrimPrefix(domain, "*.")
	return domain
}

// SetWhitelist replaces the whitelist.
func (e *Engine) SetWhitelist(domains []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.whitelist = make(map[string]struct{}, len(domains))
	for _, d := range domains {
		if d = normalize(d); d != "" {
			e.whitelist[d] = struct{}{}
		}
	}
}

// SetBlacklist replaces the user blacklist.
func (e *Engine) SetBlacklist(domains []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.blacklist = make(map[string]struct{}, len(domains))
	for _, d := range domains {
		if d = normalize(d); d != "" {
			e.blacklist[d] = struct{}{}
		}
	}
}

// SetRegexRules compiles and replaces the regex rule set. Invalid patterns are
// returned as errors and skipped.
func (e *Engine) SetRegexRules(patterns []struct {
	Pattern string
	Allow   bool
}) []error {
	var errs []error
	compiled := make([]compiledRegex, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		compiled = append(compiled, compiledRegex{re: re, allow: p.Allow})
	}
	e.mu.Lock()
	e.regexes = compiled
	e.mu.Unlock()
	return errs
}

// ReplaceBlocked swaps in a freshly built blocked set and per-list counts.
// Building off-lock keeps lookups fast during updates.
func (e *Engine) ReplaceBlocked(blocked map[string]string, counts map[string]int) {
	e.mu.Lock()
	e.blocked = blocked
	e.counts = counts
	e.mu.Unlock()
}

// Lookup decides whether domain should be blocked.
func (e *Engine) Lookup(domain string) Result {
	d := normalize(domain)
	e.mu.RLock()
	defer e.mu.RUnlock()

	// 1 & 3: regex rules. Allow rules win over block rules, so scan allows first.
	for _, r := range e.regexes {
		if r.allow && r.re.MatchString(d) {
			return Result{Decision: Allow, Reason: "regex-allow"}
		}
	}
	// 2: whitelist (exact + parent wildcard).
	if name, ok := matchHierarchy(e.whitelist, d); ok {
		_ = name
		return Result{Decision: Allow, Reason: "whitelist"}
	}
	// 3: regex block rules.
	for _, r := range e.regexes {
		if !r.allow && r.re.MatchString(d) {
			return Result{Decision: Block, Reason: "regex"}
		}
	}
	// 4: user blacklist.
	if _, ok := matchHierarchy(e.blacklist, d); ok {
		return Result{Decision: Block, Reason: "blacklist", List: "blacklist"}
	}
	// 5: community blocklists.
	if list, ok := matchHierarchyVal(e.blocked, d); ok {
		return Result{Decision: Block, Reason: "blocklist", List: list}
	}
	// 6: default allow.
	return Result{Decision: Allow, Reason: "ok"}
}

// matchHierarchy reports whether d or any of its parent domains is in set.
func matchHierarchy(set map[string]struct{}, d string) (string, bool) {
	for {
		if _, ok := set[d]; ok {
			return d, true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return "", false
		}
		d = d[i+1:]
	}
}

// matchHierarchyVal is matchHierarchy for a map with string values.
func matchHierarchyVal(set map[string]string, d string) (string, bool) {
	for {
		if v, ok := set[d]; ok {
			return v, true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return "", false
		}
		d = d[i+1:]
	}
}

// Stats returns the total blocked-domain count and per-list counts.
func (e *Engine) Stats() (total int, perList map[string]int) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	perList = make(map[string]int, len(e.counts))
	for k, v := range e.counts {
		perList[k] = v
		total += v
	}
	return total, perList
}
