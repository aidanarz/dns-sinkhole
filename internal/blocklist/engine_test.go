package blocklist

import "testing"

func newTestEngine() *Engine {
	e := New()
	e.ReplaceBlocked(map[string]string{
		"doubleclick.net": "ads",
		"evil.com":        "malware",
	}, map[string]int{"ads": 1, "malware": 1})
	e.SetWhitelist([]string{"good.evil.com"})
	e.SetBlacklist([]string{"custom-bad.com", "*.tracker.io"})
	e.SetRegexRules([]struct {
		Pattern string
		Allow   bool
	}{
		{Pattern: `\.metrics\.`, Allow: false},
		{Pattern: `^safe\.metrics\.com$`, Allow: true},
	})
	return e
}

func TestLookup(t *testing.T) {
	e := newTestEngine()
	cases := []struct {
		domain string
		block  bool
		reason string
	}{
		{"doubleclick.net", true, "blocklist"},
		{"ads.doubleclick.net", true, "blocklist"}, // subdomain wildcard
		{"evil.com", true, "blocklist"},
		{"good.evil.com", false, "whitelist"},      // whitelist beats blocklist
		{"custom-bad.com", true, "blacklist"},
		{"x.tracker.io", true, "blacklist"},        // wildcard blacklist
		{"a.metrics.io", true, "regex"},            // regex block
		{"safe.metrics.com", false, "regex-allow"}, // regex allow wins
		{"clean.example.org", false, "ok"},
	}
	for _, c := range cases {
		got := e.Lookup(c.domain)
		blocked := got.Decision == Block
		if blocked != c.block {
			t.Errorf("%s: blocked=%v want %v", c.domain, blocked, c.block)
		}
		if got.Reason != c.reason {
			t.Errorf("%s: reason=%q want %q", c.domain, got.Reason, c.reason)
		}
	}
}

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"Example.COM.": "example.com",
		"*.ads.net":    "ads.net",
		"  foo.com  ":  "foo.com",
	}
	for in, want := range cases {
		if got := normalize(in); got != want {
			t.Errorf("normalize(%q)=%q want %q", in, got, want)
		}
	}
}

func TestParseLine(t *testing.T) {
	cases := []struct {
		line, format, want string
	}{
		{"0.0.0.0 ads.com", "hosts", "ads.com"},
		{"127.0.0.1 tracker.net # comment", "hosts", "tracker.net"},
		{"0.0.0.0 localhost", "hosts", ""},
		{"192.168.1.1 router.lan", "hosts", ""}, // non-sinkhole IP ignored
		{"plain-domain.com", "domains", "plain-domain.com"},
		{"# comment", "domains", ""},
		{"notadomain", "domains", ""},
	}
	for _, c := range cases {
		s := Source{Format: c.format}
		if got := parseLine(c.line, s.Format); got != c.want {
			t.Errorf("parseLine(%q,%s)=%q want %q", c.line, c.format, got, c.want)
		}
	}
}
