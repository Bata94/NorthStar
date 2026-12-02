// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package resolver

import (
	"context"
	"net"
	"testing"

	"github.com/bata94/northstar/cache"
	"github.com/bata94/northstar/config"
	"github.com/bata94/northstar/dns"
	"github.com/bata94/northstar/internal/testutil"
)

// TestUpstreamReplyValidationWrongID verifies that a reply whose transaction
// ID does not match the query is rejected instead of cached.
func TestUpstreamReplyValidationWrongID(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstreamRaw(t, "udp", func(data []byte) []byte {
		// Deliberately wrong ID: do not echo the query ID.
		return testutil.BuildDNSResponse("secure.example.com.", dns.TypeA, net.ParseIP("1.2.3.4").To4())
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	_, _, err := resolve(context.Background(), "secure.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err == nil {
		t.Fatal("expected error for ID-mismatched reply")
	}

	// The poisoned reply must not be cached.
	if _, found := c.Peek(context.Background(), "secure.example.com.", dns.TypeA); found {
		t.Fatal("mismatched reply was cached")
	}
}

// TestUpstreamReplyValidationWrongQuestion verifies that a reply whose
// question does not match the query is rejected.
func TestUpstreamReplyValidationWrongQuestion(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		// Echo the ID but answer for a different name.
		var req dns.Message
		if err := req.Parse(data); err != nil {
			return nil
		}
		resp := testutil.BuildDNSResponse("other.example.com.", dns.TypeA, net.ParseIP("1.2.3.4").To4())
		resp[0] = data[0]
		resp[1] = data[1]
		return resp
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	_, _, err := resolve(context.Background(), "secure.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err == nil {
		t.Fatal("expected error for question-mismatched reply")
	}
}

// TestUpstreamReplyValidationAccepted verifies a matching reply is accepted
// even when the echoed question name differs in case (RFC 4343).
func TestUpstreamReplyValidationAccepted(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		var req dns.Message
		if err := req.Parse(data); err != nil {
			return nil
		}
		q := req.Question()
		resp := testutil.BuildDNSResponse(q, req.Questions[0].Type, net.ParseIP("1.2.3.4").To4())
		resp[0] = data[0]
		resp[1] = data[1]
		return resp
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	entry, _, err := resolve(context.Background(), "MiXeD-CaSe.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(entry.Answers) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(entry.Answers))
	}
}

// TestRebindingProtectionNXDomain verifies that an upstream answer containing
// a private address is turned into NXDOMAIN and never cached.
func TestRebindingProtectionNXDomain(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	rc.Rebinding.Store(&config.RebindingPolicy{
		Enabled:  true,
		Action:   "nxdomain",
		Networks: mustCIDRs(t, "127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16"),
	})
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		var req dns.Message
		if err := req.Parse(data); err != nil {
			return nil
		}
		q := req.Question()
		// Answer contains the cloud metadata IP — classic rebinding target.
		resp := testutil.BuildDNSResponse(q, dns.TypeA, net.ParseIP("169.254.169.254").To4())
		resp[0] = data[0]
		resp[1] = data[1]
		return resp
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	entry, _, err := resolve(context.Background(), "rebind.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if entry.RCode != dns.RcodeNXDOMAIN {
		t.Fatalf("RCode = %d, want NXDOMAIN (3)", entry.RCode)
	}
	if len(entry.Answers) != 0 {
		t.Fatalf("expected no answers, got %d", len(entry.Answers))
	}

	// The blocked answer must not be in the cache.
	if cached, found := c.Peek(context.Background(), "rebind.example.com.", dns.TypeA); found {
		for _, rr := range cached.Answers {
			if rr.Type == dns.TypeA && net.IP(rr.RData).String() == "169.254.169.254" {
				t.Fatal("blocked address was cached")
			}
		}
	}
}

// TestRebindingProtectionFilter verifies that the "filter" action keeps the
// response but drops only the blocked address records.
func TestRebindingProtectionFilter(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	rc.Rebinding.Store(&config.RebindingPolicy{
		Enabled:  true,
		Action:   "filter",
		Networks: mustCIDRs(t, "10.0.0.0/8"),
	})
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		var req dns.Message
		if err := req.Parse(data); err != nil {
			return nil
		}
		q := req.Question()
		packed := testutil.BuildMultipleAResponse(q, []net.IP{
			net.ParseIP("10.0.0.5"),
			net.ParseIP("93.184.216.34"),
		})
		packed[0] = data[0]
		packed[1] = data[1]
		return packed
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	entry, _, err := resolve(context.Background(), "mixed.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if entry.RCode != dns.RcodeSuccess {
		t.Fatalf("RCode = %d, want success (0)", entry.RCode)
	}
	if len(entry.Answers) != 1 {
		t.Fatalf("expected 1 answer after filtering, got %d", len(entry.Answers))
	}
	if got := net.IP(entry.Answers[0].RData).String(); got != "93.184.216.34" {
		t.Fatalf("remaining answer = %s, want 93.184.216.34", got)
	}
}

// TestClientEDNSClamped verifies the EDNS payload clamp (anti-amplification).
func TestClientEDNSClamped(t *testing.T) {
	msg := &dns.Message{
		Header:    dns.Header{QDCount: 1, ARCount: 1},
		Questions: []dns.Question{{Name: "x.example.com.", Type: dns.TypeA, Class: 1}},
		Additionals: []dns.ResourceRecord{{
			Name: "", Type: dns.TypeOPT, Class: 65535, TTL: 0,
		}},
	}
	size, _, version := clientEDNS(msg)
	if size != 4096 {
		t.Errorf("clamped size = %d, want 4096", size)
	}
	if version != 0 {
		t.Errorf("version = %d, want 0", version)
	}

	// Small sizes are raised to the RFC 1035 minimum.
	msg.Additionals[0].Class = 100
	size, _, _ = clientEDNS(msg)
	if size != 512 {
		t.Errorf("clamped size = %d, want 512", size)
	}
}

func mustCIDRs(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, s := range cidrs {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", s, err)
		}
		out = append(out, n)
	}
	return out
}
