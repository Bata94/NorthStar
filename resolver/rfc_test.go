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

func TestRFC1035_UnknownQtype(t *testing.T) {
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
		return testutil.BuildEmptyNOERRORResponse(q, req.Questions[0].Type)
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "example.com.", 100, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if result.RCode != dns.RcodeSuccess {
		t.Errorf("expected RCODE 0 for unknown qtype, got %d", result.RCode)
	}
}

func TestRFC2181_CNAMEDifferentQtype(t *testing.T) {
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
		switch req.Questions[0].Type {
		case dns.TypeCNAME:
			return testutil.BuildCNAMEResponse("alias.example.com.", "canonical.example.com.")
		case dns.TypeA:
			return testutil.BuildCNAMEChainResponse("alias.example.com.", "canonical.example.com.",
				"canonical.example.com.", 1, net.ParseIP("1.2.3.4").To4())
		default:
			return testutil.BuildNXDOMAINResponse(q, req.Questions[0].Type)
		}
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	ctx := context.Background()
	resultA, _, err := resolve(ctx, "alias.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if resultA == nil || len(resultA.Answers) == 0 {
		t.Fatal("expected records via CNAME chain")
	}
	foundA := false
	for _, ans := range resultA.Answers {
		if ans.Type == dns.TypeA {
			foundA = true
			break
		}
	}
	if !foundA {
		t.Errorf("expected at least one A record in CNAME chain response, got types: %v", answerTypes(resultA.Answers))
	}
	foundCNAME := false
	for _, ans := range resultA.Answers {
		if ans.Type == dns.TypeCNAME {
			foundCNAME = true
			break
		}
	}
	if !foundCNAME {
		t.Error("expected CNAME record in CNAME chain response")
	}
}

func TestRFC2181_NegativeTTL(t *testing.T) {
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

	result, _, err := resolve(context.Background(), "nxdomain.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if result.RCode != 0 {
		t.Errorf("expected RCODE 0 (NODATA with SOA), got %d", result.RCode)
	}
}

func TestRFC2308_NXDOMAIN_Caching(t *testing.T) {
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
	result, _, err := resolve(ctx, "nxdomain-cache-test.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}

	cached, found := c.Peek(ctx, "nxdomain-cache-test.example.com.", dns.TypeA)
	if !found {
		t.Error("expected NODATA/NXDOMAIN response to be cached")
	}
	if cached != nil && cached.RCode == dns.RcodeSuccess && len(cached.Answers) == 0 {
	} else if cached != nil && cached.RCode == dns.RcodeNXDOMAIN {
	} else if cached != nil {
		t.Errorf("unexpected RCODE in cache, got %d, expected 0 (NODATA) or 3 (NXDOMAIN)", cached.RCode)
	}
}

// TestRFC2308_ReferralNotCached verifies that a delegation response
// (NOERROR, no answers, NS in authority, no SOA) is served but not stored
// in the cache, so it cannot poison the query name as a negative entry.
func TestRFC2308_ReferralNotCached(t *testing.T) {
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
		resp := dns.Message{
			Header: dns.Header{
				ID:      req.Header.ID,
				Flags:   0x8180, // QR + RD + RA, NOERROR
				QDCount: 1,
				NSCount: 1,
			},
			Questions: []dns.Question{{Name: q, Type: req.Questions[0].Type, Class: 1}},
			Authorities: []dns.ResourceRecord{{
				Name: q, Type: dns.TypeNS, Class: 1, TTL: 300,
				RDLength: 2, RData: []byte{0x01, 'x'},
			}},
		}
		return resp.Pack()
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	ctx := context.Background()
	result, _, err := resolve(ctx, "delegated.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || result.RCode != dns.RcodeSuccess {
		t.Fatalf("expected referral response served with RCODE 0, got %+v", result)
	}

	if _, found := c.Peek(ctx, "delegated.example.com.", dns.TypeA); found {
		t.Error("referral must not be cached")
	}
}

func TestRFC2308_NODATA_Caching(t *testing.T) {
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
			"ns1.example.com.", "hostmaster.example.com.", 1, 3600, 900, 86400, 300)
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	ctx := context.Background()
	result, _, err := resolve(ctx, "nodata-test.example.com.", dns.TypeMX, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if result.RCode != dns.RcodeSuccess {
		t.Errorf("expected RCODE 0 for NODATA, got %d", result.RCode)
	}
	if len(result.Answers) != 0 {
		t.Errorf("expected 0 answers for NODATA, got %d", len(result.Answers))
	}

	cached, found := c.Peek(ctx, "nodata-test.example.com.", dns.TypeMX)
	if !found {
		t.Error("expected NODATA entry to be cached")
	}
	if cached != nil && len(cached.Answers) != 0 {
		t.Errorf("expected 0 answers in cache, got %d", len(cached.Answers))
	}
}

func TestRFC6891_EDNSVersionOK(t *testing.T) {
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
		hasOPT := false
		for _, rr := range req.Additionals {
			if rr.Type == dns.TypeOPT {
				hasOPT = true
				break
			}
		}
		if !hasOPT {
			return testutil.BuildDNSResponse(q, 1, net.ParseIP("1.2.3.4").To4())
		}
		return testutil.BuildEDNSResponse(q, 1, net.ParseIP("5.6.7.8").To4(), 1232, 0, false, nil)
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "edns-test.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if result.RCode != dns.RcodeSuccess {
		t.Errorf("expected RCODE 0, got %d", result.RCode)
	}
}

func TestRFC6891_EDNSUnknownVersion(t *testing.T) {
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
		hasEDNS := false
		for _, rr := range req.Additionals {
			if rr.Type == dns.TypeOPT {
				hasEDNS = true
				break
			}
		}
		if hasEDNS {
			return testutil.BuildEDNSResponse(q, 1, net.ParseIP("5.6.7.8").To4(), 1232, 0, false, nil)
		}
		return testutil.BuildDNSResponse(q, 1, net.ParseIP("1.2.3.4").To4())
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "edns-version-test.example.com.", dns.TypeA, g, c, 512, "udp", rc, true, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
}

func TestRFC5625_DNSProxyRDFlag(t *testing.T) {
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
		flags := req.Header.Flags
		hasRD := (flags & 0x0100) != 0
		respFlags := uint16(0x8180)
		if hasRD {
			respFlags |= 0x0100
		}
		respFlags |= 0x0020
		return testutil.BuildResponseWithFlags(q, 1, net.ParseIP("1.2.3.4").To4(), respFlags)
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "proxy-rd-test.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if result.RCode != dns.RcodeSuccess {
		t.Errorf("expected RCODE 0, got %d", result.RCode)
	}
}

func TestRFC4343_CaseInsensitivity(t *testing.T) {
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
		return testutil.BuildDNSResponse(q, req.Questions[0].Type, net.ParseIP("1.2.3.4").To4())
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	ctx := context.Background()
	resultLower, _, err := resolve(ctx, "CaseSensitive-Test.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if resultLower == nil || len(resultLower.Answers) == 0 {
		t.Fatal("expected answer for mixed-case query")
	}

	resultUpper, _, err := resolve(ctx, "CASESENSITIVE-TEST.EXAMPLE.COM.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if resultUpper == nil || len(resultUpper.Answers) == 0 {
		t.Fatal("expected answer for uppercase query")
	}

	if resultLower.RCode != resultUpper.RCode {
		t.Errorf("RCODE mismatch: lower=%d, upper=%d", resultLower.RCode, resultUpper.RCode)
	}
}

func TestRFC8767_ServeStalePositive(t *testing.T) {
	rc := testRuntimeConfig(300)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		var req dns.Message
		if err := req.Parse(data); err != nil {
			return testutil.BuildNXDOMAINResponse("unknown.", 1)
		}
		q := req.Question()
		return testutil.BuildDNSResponse(q, 1, net.ParseIP("1.2.3.4").To4())
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	ip := net.ParseIP("10.0.0.1").To4()
	staleEntry := cache.NewEntry("serve-stale-test.example.com.", dns.TypeA, 0,
		[]dns.ResourceRecord{{
			Name: "serve-stale-test.example.com.", Type: dns.TypeA, Class: 1, TTL: 1,
			RDLength: uint16(len(ip)),
			RData:    ip,
		}}, nil, nil, 0, 0, 0, 0)
	staleEntry.ExpiresAt = time.Now().Add(-10 * time.Second)
	_ = c.Set(context.Background(), staleEntry)

	time.Sleep(10 * time.Millisecond)

	result, _, err := resolve(context.Background(), "serve-stale-test.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, testMetrics(), nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil stale entry")
	}
	if len(result.Answers) == 0 {
		t.Fatal("expected stale answer")
	}
	if result.Answers[0].RData[0] != 10 {
		t.Errorf("expected stale IP 10.0.0.1, got %v", result.Answers[0].RData)
	}
}

func TestRFC8767_ServeStaleDisabled(t *testing.T) {
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	ip := net.ParseIP("10.0.0.2").To4()
	staleEntry := cache.NewEntry("serve-stale-disabled.example.com.", dns.TypeA, 0,
		[]dns.ResourceRecord{{
			Name: "serve-stale-disabled.example.com.", Type: dns.TypeA, Class: 1, TTL: 1,
			RDLength: uint16(len(ip)),
			RData:    ip,
		}}, nil, nil, 0, 0, 0, 0)
	staleEntry.ExpiresAt = time.Now().Add(-10 * time.Second)
	_ = c.Set(context.Background(), staleEntry)

	time.Sleep(10 * time.Millisecond)

	m := testMetrics()
	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		var req dns.Message
		if err := req.Parse(data); err != nil {
			return testutil.BuildNXDOMAINResponse("unknown.", 1)
		}
		q := req.Question()
		return testutil.BuildDNSResponse(q, 1, net.ParseIP("1.2.3.4").To4())
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "serve-stale-disabled.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if len(result.Answers) == 0 {
		t.Fatal("expected answer")
	}
}

func TestTruncation_TCBit(t *testing.T) {
	m := testMetrics()
	rc := testRuntimeConfig(0)
	c := cache.NewMemory(0, nil)
	defer c.Close()

	var callCount int
	mock := startMockUpstream(t, "udp", func(data []byte) []byte {
		var req dns.Message
		if err := req.Parse(data); err != nil {
			return testutil.BuildNXDOMAINResponse("unknown.", 1)
		}
		q := req.Question()
		callCount++
		return testutil.BuildTruncatedResponse(q, req.Questions[0].Type, net.ParseIP("1.2.3.4").To4())
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "truncation-test.example.com.", dns.TypeA, g, c, 512, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
}

func TestEDNS_PaddingOption(t *testing.T) {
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
		return testutil.BuildEDNSResponse(q, 1, net.ParseIP("1.2.3.4").To4(), 1232, 0, false, nil)
	})
	defer mock.Close()

	g := testGroup(t, mock.Addr())
	defer g.Close()

	result, _, err := resolve(context.Background(), "padding-test.example.com.", dns.TypeA, g, c, 1232, "udp", rc, false, m, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil entry")
	}
	if result.RCode != dns.RcodeSuccess {
		t.Errorf("expected RCODE 0, got %d", result.RCode)
	}
}

func answerTypes(rrs []dns.ResourceRecord) []int {
	var types []int
	for _, rr := range rrs {
		types = append(types, int(rr.Type))
	}
	return types
}
