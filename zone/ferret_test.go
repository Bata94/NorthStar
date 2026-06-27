// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package zone

import (
	"net"
	"testing"

	"github.com/bata94/northstar/dns"
)

func TestFerret_NXDOMAINvsNODATA(t *testing.T) {
	z := New("example.com.", []Record{
		&SOARecord{
			Name: "example.com.", TTLSec: 3600,
			MName: "ns1.example.com.", RName: "admin.example.com.",
			Serial: 1, Refresh: 3600, Retry: 900, Expire: 86400, Minimum: 3600,
		},
		&NSRecord{Name: "example.com.", TTLSec: 3600, Target: "ns1.example.com."},
		&ARecord{Name: "example.com.", TTLSec: 300, IP: net.ParseIP("192.0.2.1")},
	}, nil, nil, nil, nil)

	reqNX := &dns.Message{
		Header: dns.Header{ID: 42, Flags: 0x0100, QDCount: 1},
		Questions: []dns.Question{
			{Name: "nonexistent.example.com.", Type: dns.TypeA, Class: 1},
		},
	}
	respNX := BuildResponse(reqNX, z, "nonexistent.example.com.", dns.TypeA)
	if respNX.Header.Flags&0x000F != 3 {
		t.Errorf("expected NXDOMAIN for nonexistent name, got RCODE %d", respNX.Header.Flags&0x000F)
	}

	reqND := &dns.Message{
		Header: dns.Header{ID: 43, Flags: 0x0100, QDCount: 1},
		Questions: []dns.Question{
			{Name: "example.com.", Type: dns.TypeMX, Class: 1},
		},
	}
	respND := BuildResponse(reqND, z, "example.com.", dns.TypeMX)
	if respND.Header.Flags&0x000F != 0 {
		t.Errorf("expected NOERROR (NODATA) for existing name with wrong type, got RCODE %d", respND.Header.Flags&0x000F)
	}
	if len(respND.Answers) != 0 {
		t.Errorf("expected 0 answers for NODATA, got %d", len(respND.Answers))
	}
}

func TestFerret_CNAMEChainAuthoritative(t *testing.T) {
	z := New("example.com.", []Record{
		&SOARecord{
			Name: "example.com.", TTLSec: 3600,
			MName: "ns1.example.com.", RName: "admin.example.com.",
			Serial: 1, Refresh: 3600, Retry: 900, Expire: 86400, Minimum: 3600,
		},
		&CNAMERecord{Name: "alias.example.com.", TTLSec: 300, Target: "target.example.com."},
		&ARecord{Name: "target.example.com.", TTLSec: 300, IP: net.ParseIP("1.2.3.4")},
	}, nil, nil, nil, nil)

	req := &dns.Message{
		Header: dns.Header{ID: 42, Flags: 0x0100, QDCount: 1},
		Questions: []dns.Question{
			{Name: "alias.example.com.", Type: dns.TypeA, Class: 1},
		},
	}

	resp := BuildResponse(req, z, "alias.example.com.", dns.TypeA)
	if resp.Header.Flags&0x000F != 0 {
		t.Errorf("expected NOERROR, got RCODE %d", resp.Header.Flags&0x000F)
	}
	if len(resp.Answers) != 2 {
		t.Fatalf("expected 2 answers (CNAME + A), got %d", len(resp.Answers))
	}
	if resp.Answers[0].Type != dns.TypeCNAME {
		t.Errorf("expected first answer to be CNAME, got type %d", resp.Answers[0].Type)
	}
	if resp.Answers[1].Type != dns.TypeA {
		t.Errorf("expected second answer to be A, got type %d", resp.Answers[1].Type)
	}
}

func TestFerret_SOAInAuthority(t *testing.T) {
	z := New("example.com.", []Record{
		&SOARecord{
			Name: "example.com.", TTLSec: 3600,
			MName: "ns1.example.com.", RName: "admin.example.com.",
			Serial: 1, Refresh: 3600, Retry: 900, Expire: 86400, Minimum: 3600,
		},
		&NSRecord{Name: "example.com.", TTLSec: 3600, Target: "ns1.example.com."},
		&ARecord{Name: "example.com.", TTLSec: 300, IP: net.ParseIP("192.0.2.1")},
	}, nil, nil, nil, nil)

	reqNX := &dns.Message{
		Header: dns.Header{ID: 1, Flags: 0x0100, QDCount: 1},
		Questions: []dns.Question{
			{Name: "nonexistent.example.com.", Type: dns.TypeA, Class: 1},
		},
	}
	respNX := BuildResponse(reqNX, z, "nonexistent.example.com.", dns.TypeA)
	if len(respNX.Authorities) == 0 {
		t.Error("expected SOA in authority for NXDOMAIN")
	}
	hasSOA := false
	for _, rr := range respNX.Authorities {
		if rr.Type == dns.TypeSOA {
			hasSOA = true
			break
		}
	}
	if !hasSOA {
		t.Error("expected SOA record in authority for NXDOMAIN")
	}

	reqND := &dns.Message{
		Header: dns.Header{ID: 2, Flags: 0x0100, QDCount: 1},
		Questions: []dns.Question{
			{Name: "example.com.", Type: dns.TypeMX, Class: 1},
		},
	}
	respND := BuildResponse(reqND, z, "example.com.", dns.TypeMX)
	hasSOA2 := false
	for _, rr := range respND.Authorities {
		if rr.Type == dns.TypeSOA {
			hasSOA2 = true
			break
		}
	}
	if !hasSOA2 {
		t.Error("expected SOA record in authority for NODATA")
	}
}
