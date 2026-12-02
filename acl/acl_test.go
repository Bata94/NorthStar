package acl

import (
	"testing"

	"github.com/bata94/northstar/config"
)

func mustRuleSet(t *testing.T, configs []config.ACLConfig) *RuleSet {
	t.Helper()
	rs, err := NewRuleSet(configs)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestZoneMatchingLabelBoundary(t *testing.T) {
	rs := mustRuleSet(t, []config.ACLConfig{
		{Name: "zone-rule", Action: "refuse", Zone: "example.com"},
	})

	tests := []struct {
		name   string
		domain string
		match  bool
	}{
		{"exact", "example.com", true},
		{"subdomain", "www.example.com", true},
		{"deep subdomain", "a.b.example.com", true},
		{"trailing dot", "www.example.com.", true},
		{"exact trailing dot", "example.com.", true},
		{"not a subdomain", "badexample.com", false},
		{"other tld", "example.org", false},
		{"prefix match trap", "notexample.com", false},
		{"case insensitive", "WWW.Example.COM", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := rs.Match("192.0.2.10", tt.domain, "udp")
			if tt.match && rule == nil {
				t.Errorf("expected zone rule to match %q", tt.domain)
			}
			if !tt.match && rule != nil {
				t.Errorf("expected zone rule NOT to match %q (got rule %q)", tt.domain, rule.Name)
			}
		})
	}
}

func TestZoneMatchingCaseInsensitiveRule(t *testing.T) {
	rs := mustRuleSet(t, []config.ACLConfig{
		{Name: "mixed", Action: "refuse", Zone: "Example.COM."},
	})
	if rs.Match("192.0.2.10", "www.example.com", "udp") == nil {
		t.Error("expected case-insensitive zone match")
	}
}

func TestMatchBySubnet(t *testing.T) {
	rs := mustRuleSet(t, []config.ACLConfig{
		{Name: "lan", Action: "drop", Subnet: "10.0.0.0/8"},
		{Name: "any", Action: "allow"},
	})

	if rule := rs.Match("10.1.2.3", "example.com", "udp"); rule == nil || rule.Name != "lan" {
		t.Errorf("expected lan rule to match, got %+v", rule)
	}
	if rule := rs.Match("192.168.1.1", "example.com", "udp"); rule == nil || rule.Name != "any" {
		t.Errorf("expected any rule to match, got %+v", rule)
	}
}

func TestMatchByProtocol(t *testing.T) {
	rs := mustRuleSet(t, []config.ACLConfig{
		{Name: "tcp-only", Action: "refuse", Protocol: "tcp"},
	})
	if rs.Match("192.0.2.1", "example.com", "tcp") == nil {
		t.Error("expected tcp rule to match tcp")
	}
	if rs.Match("192.0.2.1", "example.com", "udp") != nil {
		t.Error("expected tcp rule not to match udp")
	}
}

func TestMatchUpstreamRoute(t *testing.T) {
	rs := mustRuleSet(t, []config.ACLConfig{
		{Name: "route", Action: "route", Zone: "internal.local", Upstream: "dns-internal"},
	})

	rule := rs.MatchUpstream("192.0.2.1", "host.internal.local", "udp", "dns-internal")
	if rule == nil || rule.Upstream != "dns-internal" {
		t.Errorf("expected route rule, got %+v", rule)
	}
	if rs.MatchUpstream("192.0.2.1", "host.internal.local", "udp", "other") != nil {
		t.Error("route rule must not match a different upstream")
	}
	// Empty upstream name falls back to plain Match, ignoring Upstream.
	if rs.MatchUpstream("192.0.2.1", "host.internal.local", "udp", "") == nil {
		t.Error("expected fallback match with empty upstream")
	}
}

func TestInvalidRules(t *testing.T) {
	tests := []config.ACLConfig{
		{Name: "", Action: "allow"},
		{Name: "x", Action: "bogus"},
		{Name: "x", Action: "allow", Protocol: "quic"},
		{Name: "x", Action: "allow", Subnet: "not-a-cidr"},
	}
	for _, c := range tests {
		if _, err := NewRuleSet([]config.ACLConfig{c}); err == nil {
			t.Errorf("expected error for rule %+v", c)
		}
	}
}

func TestInvalidClientIP(t *testing.T) {
	rs := mustRuleSet(t, []config.ACLConfig{{Name: "any", Action: "allow"}})
	if rs.Match("not-an-ip", "example.com", "udp") != nil {
		t.Error("invalid client IP must not match")
	}
}
