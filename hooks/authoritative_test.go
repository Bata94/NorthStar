package hooks

import (
	"context"
	"testing"

	"github.com/bata94/northstar/config"
	"github.com/bata94/northstar/dns"
	"github.com/bata94/northstar/zone"
)

func axfrTestZone(t *testing.T, allowTransfer []string) *zone.Zone {
	t.Helper()
	z, err := zone.ParseZoneConfig(config.ZoneConfig{
		Name: "example.com.",
		Records: []config.ZoneRecordConfig{
			{Name: "@", Type: "SOA", TTL: 3600,
				MName: ptr("ns1.example.com."), RName: ptr("hostmaster.example.com."),
				Serial: ptrU32(1), Refresh: ptrU32(3600), Retry: ptrU32(900),
				Expire: ptrU32(86400), Minimum: ptrU32(300)},
			{Name: "@", Type: "NS", TTL: 3600, Target: ptr("ns1.example.com.")},
			{Name: "@", Type: "A", TTL: 300, IP: ptr("192.0.2.1")},
		},
		AllowTransfer: allowTransfer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func TestAuthoritativeHookPriorityAfterAcl(t *testing.T) {
	h := NewAuthoritativeHook([]*zone.Zone{axfrTestZone(t, nil)})
	if p := h.Priority(); p != 160 {
		t.Errorf("authoritative priority = %d, want 160 (after ACL 150, before blocking 200)", p)
	}
}

func TestZoneTransferDeniedByDefault(t *testing.T) {
	z := axfrTestZone(t, nil)
	if z.AllowTransfer("192.0.2.10") {
		t.Error("transfer must be denied when allow_transfer is empty")
	}
	if z.AllowTransfer("127.0.0.1") {
		t.Error("transfer must be denied even for loopback when allow_transfer is empty")
	}
}

func TestZoneTransferAllowedForCIDR(t *testing.T) {
	z := axfrTestZone(t, []string{"192.0.2.0/24", "2001:db8::/32"})
	if !z.AllowTransfer("192.0.2.10") {
		t.Error("client inside allowed CIDR must be permitted")
	}
	if !z.AllowTransfer("2001:db8::1") {
		t.Error("IPv6 client inside allowed CIDR must be permitted")
	}
	if z.AllowTransfer("198.51.100.7") {
		t.Error("client outside allowed CIDRs must be denied")
	}
	if z.AllowTransfer("not-an-ip") {
		t.Error("unparseable client IP must be denied")
	}
}

func TestAuthoritativeHookAXFRDeniedWhenNotAllowed(t *testing.T) {
	h := NewAuthoritativeHook([]*zone.Zone{axfrTestZone(t, nil)})

	var sent [][]byte
	req := &dns.Message{
		Header:    dns.Header{ID: 42, Flags: 0x0100, QDCount: 1},
		Questions: []dns.Question{{Name: "example.com.", Type: dns.TypeAXFR, Class: 1}},
	}
	ctx := &Context{
		Ctx:      context.Background(),
		Request:  req,
		ClientIP: "203.0.113.5",
		Network:  "tcp",
		Send:     func(b []byte) error { sent = append(sent, b); return nil },
	}

	err := h.Handle(ctx)
	if err != ErrHookStop {
		t.Fatalf("expected ErrHookStop, got %v", err)
	}
	if len(sent) != 1 {
		t.Fatalf("expected exactly one response, got %d", len(sent))
	}
	var resp dns.Message
	if err := resp.Parse(sent[0]); err != nil {
		t.Fatal(err)
	}
	if resp.Header.Flags&0x000F != dns.RcodeRefused {
		t.Errorf("expected REFUSED rcode, got %d", resp.Header.Flags&0x000F)
	}
}

func TestAuthoritativeHookAXFRServedWhenAllowed(t *testing.T) {
	h := NewAuthoritativeHook([]*zone.Zone{axfrTestZone(t, []string{"0.0.0.0/0"})})

	var sent [][]byte
	req := &dns.Message{
		Header:    dns.Header{ID: 42, Flags: 0x0100, QDCount: 1},
		Questions: []dns.Question{{Name: "example.com.", Type: dns.TypeAXFR, Class: 1}},
	}
	ctx := &Context{
		Ctx:      context.Background(),
		Request:  req,
		ClientIP: "203.0.113.5",
		Network:  "tcp",
		Send:     func(b []byte) error { sent = append(sent, b); return nil },
	}

	err := h.Handle(ctx)
	if err != ErrHookStop {
		t.Fatalf("expected ErrHookStop, got %v", err)
	}
	// AXFR sends multiple messages (SOA, records, SOA).
	if len(sent) < 3 {
		t.Fatalf("expected AXFR stream of >= 3 messages, got %d", len(sent))
	}
	var resp dns.Message
	if err := resp.Parse(sent[0]); err != nil {
		t.Fatal(err)
	}
	if resp.Header.Flags&0x000F != dns.RcodeSuccess {
		t.Errorf("expected NOERROR rcode, got %d", resp.Header.Flags&0x000F)
	}
}

func ptr(s string) *string    { return &s }
func ptrU32(v uint32) *uint32 { return &v }
