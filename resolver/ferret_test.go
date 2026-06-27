// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package resolver

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/bata94/northstar/cache"
	"github.com/bata94/northstar/dns"
	"github.com/bata94/northstar/internal/testutil"
)

func TestFerret_SelfReferentialCNAME(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		return testutil.BuildCNAMEResponseForQuery("a.example.com.", dns.TypeA, "a.example.com.")
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "a.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if len(result.Answers) != 1 {
		t.Fatalf("expected 1 answer (CNAME), got %d", len(result.Answers))
	}
	if result.Answers[0].Type != dns.TypeCNAME {
		t.Errorf("expected CNAME record, got type %d", result.Answers[0].Type)
	}
	if result.RCode != dns.RcodeSuccess {
		t.Errorf("expected RCODE 0, got %d", result.RCode)
	}
}

func TestFerret_StarInCNAMERdata(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		return testutil.BuildCNAMEResponseForQuery("foo.example.com.", dns.TypeA, "www.*.example.com.")
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "foo.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if len(result.Answers) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(result.Answers))
	}
	if result.Answers[0].Type != dns.TypeCNAME {
		t.Fatalf("expected CNAME record, got type %d", result.Answers[0].Type)
	}
	if len(result.Answers[0].RData) < 3 {
		t.Fatal("CNAME RDATA too short")
	}
	starFound := false
	for i := 0; i < len(result.Answers[0].RData)-1; i++ {
		if result.Answers[0].RData[i] == 1 && result.Answers[0].RData[i+1] == '*' {
			starFound = true
			break
		}
	}
	if !starFound {
		t.Error("expected '*' literal preserved in CNAME target RDATA")
	}
}

func TestFerret_AAFlagPassthrough(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		return testutil.BuildResponseWithFlags("test.example.com.", dns.TypeA,
			net.ParseIP("1.2.3.4").To4(), 0x8180)
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "test.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if result.Flags&0x0400 != 0 {
		t.Error("expected AA flag to be 0 (passthrough), but it was set")
	}
}

func TestFerret_NegativeTTLFromSOAMinimum(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		var req dns.Message
		if err := req.Parse(data); err != nil {
			return testutil.BuildNXDOMAINResponse("unknown.", 1)
		}
		q := req.Question()
		return testutil.BuildSOANegativeResponse(q, req.Questions[0].Type,
			"ns1.example.com.", "hostmaster.example.com.",
			20260101, 3600, 900, 604800, 60)
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	ctx := context.Background()
	result, _, err := resolve(ctx, "ttl-test.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}

	cached, found := c.Peek(ctx, "ttl-test.example.com.", dns.TypeA)
	if !found {
		t.Fatal("expected entry to be cached")
	}
	remaining := time.Until(cached.ExpiresAt)
	if remaining.Seconds() > 65 {
		t.Errorf("expected negative TTL capped at SOA minimum (60s), got %.0fs remaining", remaining.Seconds())
	}
}

func TestFerret_MultipleAnswers(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		return testutil.BuildMultipleAResponse("multi.example.com.",
			[]net.IP{net.ParseIP("1.2.3.4"), net.ParseIP("5.6.7.8"), net.ParseIP("9.10.11.12")})
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "multi.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if len(result.Answers) != 3 {
		t.Fatalf("expected 3 answers, got %d", len(result.Answers))
	}
}
