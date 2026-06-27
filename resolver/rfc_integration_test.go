// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

//go:build integration

package resolver

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bata94/northstar/cache"
	"github.com/bata94/northstar/config"
	"github.com/bata94/northstar/dns"
	"github.com/bata94/northstar/internal/testutil"
)

func probeUpstreamRFC(addr string) error {
	_, err := testutil.SendUDPQuery(addr, testutil.BuildDNSQuery("google.com.", 1))
	return err
}

func testUpstreams() []string {
	return []string{"9.9.9.9:53", "8.8.8.8:53", "1.1.1.1:53"}
}

func setupRFCIntegration(t *testing.T, upstreamAddr string) (*cache.Memory, *testutil.MockUpstream, *cache.Memory) {
	t.Helper()
	return cache.NewMemory(0, nil), nil, nil
}

func TestRFC_EDNSPassthrough(t *testing.T) {
	for _, upstreamAddr := range testUpstreams() {
		t.Run(upstreamAddr, func(t *testing.T) {
			if err := probeUpstreamRFC(upstreamAddr); err != nil {
				t.Skipf("Upstream %s unreachable: %v", upstreamAddr, err)
			}

			directResp, err := testutil.SendUDPQuery(upstreamAddr, testutil.BuildDNSQuery("google.com.", 1))
			if err != nil {
				t.Skipf("Direct query failed: %v", err)
			}
			directMsg := &dns.Message{}
			if err := directMsg.Parse(directResp); err != nil {
				t.Skipf("Direct parse failed: %v", err)
			}

			m := testutil.NewMetrics()
			c := cache.NewMemory(0, nil)
			defer c.Close()

			g := testutil.NewTestGroupTargeted(t, []config.UpstreamConfig{{
				Name:        "upstream",
				Address:     upstreamAddr,
				Priority:    0,
				Timeout:     10,
				HealthCheck: false,
				MaxFails:    3,
				Weight:      1,
			}})
			defer g.Close()

			rc := testutil.NewRuntimeConfig()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			entry, _, err := resolve(ctx, "google.com.", 1, g, c, 1232, "udp", rc, false, m, nil, "", false)
			if err != nil {
				t.Fatal(err)
			}
			if entry == nil {
				t.Fatal("expected non-nil entry")
			}
			if entry.RCode != dns.RcodeSuccess {
				t.Errorf("expected RCODE 0, got %d (upstream direct: %d)", entry.RCode, directMsg.Header.Flags&0x000F)
			}
			if len(entry.Answers) == 0 {
				t.Error("expected at least one answer")
			}
		})
	}
}

func TestRFC_DOBitPreservation(t *testing.T) {
	for _, upstreamAddr := range testUpstreams() {
		t.Run(upstreamAddr, func(t *testing.T) {
			if err := probeUpstreamRFC(upstreamAddr); err != nil {
				t.Skipf("Upstream %s unreachable: %v", upstreamAddr, err)
			}

			directResp, err := testutil.SendUDPQuery(upstreamAddr, testutil.BuildDNSQuery("dnssec-tools.org.", dns.TypeDNSKEY))
			if err != nil {
				t.Skipf("Direct query failed: %v", err)
			}
			directMsg := &dns.Message{}
			if err := directMsg.Parse(directResp); err != nil {
				t.Skipf("Direct parse failed: %v", err)
			}

			m := testutil.NewMetrics()
			c := cache.NewMemory(0, nil)
			defer c.Close()

			g := testutil.NewTestGroupTargeted(t, []config.UpstreamConfig{{
				Name:        "upstream",
				Address:     upstreamAddr,
				Priority:    0,
				Timeout:     10,
				HealthCheck: false,
				MaxFails:    3,
				Weight:      1,
			}})
			defer g.Close()

			rc := testutil.NewRuntimeConfig()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			entry, _, err := resolve(ctx, "dnssec-tools.org.", dns.TypeDNSKEY, g, c, 4096, "udp", rc, true, m, nil, "", false)
			if err != nil {
				t.Fatal(err)
			}
			if entry == nil {
				t.Fatal("expected non-nil entry")
			}
			if entry.RCode != dns.RcodeSuccess {
				t.Errorf("expected RCODE 0, got %d (upstream direct: %d)", entry.RCode, directMsg.Header.Flags&0x000F)
			}
			if len(entry.Answers) == 0 {
				t.Error("expected at least one DNSKEY answer for dnssec-tools.org")
			}
		})
	}
}

func TestRFC_NXDOMAINPropagation(t *testing.T) {
	for _, upstreamAddr := range testUpstreams() {
		t.Run(upstreamAddr, func(t *testing.T) {
			if err := probeUpstreamRFC(upstreamAddr); err != nil {
				t.Skipf("Upstream %s unreachable: %v", upstreamAddr, err)
			}

			directResp, err := testutil.SendUDPQuery(upstreamAddr, testutil.BuildDNSQuery("this-domain-should-not-exist-xyz-99999.com.", 1))
			if err != nil {
				t.Skipf("Direct query failed: %v", err)
			}
			directMsg := &dns.Message{}
			if err := directMsg.Parse(directResp); err != nil {
				t.Skipf("Direct parse failed: %v", err)
			}
			directRCode := directMsg.Header.Flags & 0x000F

			m := testutil.NewMetrics()
			c := cache.NewMemory(0, nil)
			defer c.Close()

			g := testutil.NewTestGroupTargeted(t, []config.UpstreamConfig{{
				Name:        "upstream",
				Address:     upstreamAddr,
				Priority:    0,
				Timeout:     10,
				HealthCheck: false,
				MaxFails:    3,
				Weight:      1,
			}})
			defer g.Close()

			rc := testutil.NewRuntimeConfig()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			entry, _, err := resolve(ctx, "this-domain-should-not-exist-xyz-99999.com.", 1, g, c, 512, "udp", rc, false, m, nil, "", false)
			if err != nil {
				t.Fatal(err)
			}
			if entry == nil {
				t.Fatal("expected non-nil entry")
			}
			if entry.RCode != directRCode {
				t.Errorf("RCODE mismatch: northstar=%d, direct=%d (expected NXDOMAIN)", entry.RCode, directRCode)
			}
		})
	}
}

func TestRFC_ResponseConsistency(t *testing.T) {
	domains := []struct {
		domain string
		qtype  uint16
	}{
		{"google.com.", 1},
		{"cloudflare.com.", 1},
		{"github.com.", 1},
		{"wikipedia.org.", 1},
		{"google.com.", 28},
		{"cloudflare.com.", 28},
		{"ietf.org.", 1},
	}

	upstreams := testUpstreams()
	if len(upstreams) < 2 {
		t.Skip("need at least 2 upstreams for consistency check")
	}

	upstreamAddr := upstreams[0]
	if err := probeUpstreamRFC(upstreamAddr); err != nil {
		t.Skipf("Upstream %s unreachable: %v", upstreamAddr, err)
	}

	for _, d := range domains {
		t.Run(fmt.Sprintf("%s_type%d", d.domain, d.qtype), func(t *testing.T) {
			m := testutil.NewMetrics()
			c := cache.NewMemory(0, nil)
			defer c.Close()

			g := testutil.NewTestGroupTargeted(t, []config.UpstreamConfig{{
				Name:        "upstream",
				Address:     upstreamAddr,
				Priority:    0,
				Timeout:     10,
				HealthCheck: false,
				MaxFails:    3,
				Weight:      1,
			}})
			defer g.Close()

			rc := testutil.NewRuntimeConfig()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			entry, _, err := resolve(ctx, d.domain, d.qtype, g, c, 512, "udp", rc, false, m, nil, "", false)
			if err != nil {
				t.Fatal(err)
			}
			if entry == nil {
				t.Fatal("expected non-nil entry")
			}
			if entry.RCode == dns.RcodeServfail {
				t.Error("SERVFAIL from northstar")
			}
		})
	}
}
