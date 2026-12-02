// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package dns

import (
	"net"
	"testing"
)

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", s, err)
	}
	return n
}

func TestFilterBlockedAddresses(t *testing.T) {
	blocked := []*net.IPNet{
		mustCIDR(t, "127.0.0.0/8"),
		mustCIDR(t, "10.0.0.0/8"),
		mustCIDR(t, "169.254.0.0/16"),
		mustCIDR(t, "fc00::/7"),
		mustCIDR(t, "::1/128"),
	}

	makeA := func(ip string) ResourceRecord {
		return ResourceRecord{Name: "x.example.com.", Type: TypeA, Class: 1, TTL: 60, RData: net.ParseIP(ip).To4()}
	}
	makeAAAA := func(ip string) ResourceRecord {
		return ResourceRecord{Name: "x.example.com.", Type: TypeAAAA, Class: 1, TTL: 60, RData: net.ParseIP(ip).To16()}
	}

	records := []ResourceRecord{
		makeA("127.0.0.1"),       // blocked
		makeA("10.1.2.3"),        // blocked
		makeA("169.254.169.254"), // blocked (cloud metadata)
		makeA("1.2.3.4"),         // allowed
		makeAAAA("fd00::1"),      // blocked (ULA)
		makeAAAA("2606:4700::1"), // allowed
		{Name: "x.example.com.", Type: TypeCNAME, Class: 1, TTL: 60}, // non-address passes through
	}

	clean, blockedCount := FilterBlockedAddresses(records, blocked)
	if blockedCount != 4 {
		t.Fatalf("blockedCount = %d, want 4", blockedCount)
	}
	if len(clean) != 3 {
		t.Fatalf("len(clean) = %d, want 3", len(clean))
	}
	if clean[0].Type != TypeA || net.IP(clean[0].RData).String() != "1.2.3.4" {
		t.Errorf("clean[0] = %+v, want 1.2.3.4 A record", clean[0])
	}
	if clean[1].Type != TypeAAAA || net.IP(clean[1].RData).String() != "2606:4700::1" {
		t.Errorf("clean[1] = %+v, want 2606:4700::1 AAAA record", clean[1])
	}
	if clean[2].Type != TypeCNAME {
		t.Errorf("clean[2] type = %d, want CNAME passthrough", clean[2].Type)
	}
}

func TestFilterBlockedAddressesEmptyBlocked(t *testing.T) {
	records := []ResourceRecord{
		{Name: "x.example.com.", Type: TypeA, Class: 1, TTL: 60, RData: net.ParseIP("10.0.0.1").To4()},
	}
	clean, blockedCount := FilterBlockedAddresses(records, nil)
	if blockedCount != 0 {
		t.Errorf("blockedCount = %d, want 0", blockedCount)
	}
	if len(clean) != 1 {
		t.Errorf("len(clean) = %d, want 1", len(clean))
	}
}
