package cache

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/bata94/northstar/dns"
)

func TestMemoryTryLockTTLExpirySteals(t *testing.T) {
	m := NewMemory(100, nil)
	defer m.Close()
	ctx := context.Background()

	locked, err := m.TryLock(ctx, "northstar:inflight:x", 50*time.Millisecond)
	if err != nil || !locked {
		t.Fatalf("first TryLock = (%v, %v), want (true, nil)", locked, err)
	}
	if locked, _ = m.TryLock(ctx, "northstar:inflight:x", time.Minute); locked {
		t.Error("second TryLock before expiry must fail")
	}

	time.Sleep(80 * time.Millisecond)
	locked, err = m.TryLock(ctx, "northstar:inflight:x", time.Minute)
	if err != nil || !locked {
		t.Fatalf("TryLock after expiry = (%v, %v), want (true, nil)", locked, err)
	}
	if err := m.Unlock(ctx, "northstar:inflight:x"); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryTryLockUnlockReleases(t *testing.T) {
	m := NewMemory(100, nil)
	defer m.Close()
	ctx := context.Background()

	if locked, _ := m.TryLock(ctx, "k", time.Minute); !locked {
		t.Fatal("expected lock")
	}
	if err := m.Unlock(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if locked, _ := m.TryLock(ctx, "k", time.Minute); !locked {
		t.Error("expected lock to be re-acquirable after Unlock")
	}
}

func TestBboltTryLockTTLExpirySteals(t *testing.T) {
	b, err := NewBbolt(t.TempDir()+"/cache.db", 60, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx := context.Background()

	locked, err := b.TryLock(ctx, "northstar:inflight:x", 50*time.Millisecond)
	if err != nil || !locked {
		t.Fatalf("first TryLock = (%v, %v), want (true, nil)", locked, err)
	}
	if locked, _ = b.TryLock(ctx, "northstar:inflight:x", time.Minute); locked {
		t.Error("second TryLock before expiry must fail")
	}

	time.Sleep(80 * time.Millisecond)
	locked, err = b.TryLock(ctx, "northstar:inflight:x", time.Minute)
	if err != nil || !locked {
		t.Fatalf("TryLock after expiry = (%v, %v), want (true, nil)", locked, err)
	}
}

func makeSOARR(minTTL uint32) dns.ResourceRecord {
	rdata := make([]byte, 22)
	rdata[0] = 0x01
	rdata[1] = 'a'
	rdata[2] = 0x07
	copy(rdata[3:], "example")
	rdata[10] = 0x03
	copy(rdata[11:], "com")
	rdata[14] = 0
	// last 4 bytes = SOA minimum
	rdata[18] = byte(minTTL >> 24)
	rdata[19] = byte(minTTL >> 16)
	rdata[20] = byte(minTTL >> 8)
	rdata[21] = byte(minTTL)
	return dns.ResourceRecord{
		Name: "example.com", Type: dns.TypeSOA, Class: 1, TTL: 300,
		RDLength: uint16(len(rdata)), RData: rdata,
	}
}

func TestReferralNotCacheable(t *testing.T) {
	// Referral: NOERROR, no answers, NS records in authority, no SOA.
	ns := dns.ResourceRecord{Name: "example.com", Type: dns.TypeNS, Class: 1, TTL: 300}
	entry := NewEntry("example.com", dns.TypeA, 0, nil, []dns.ResourceRecord{ns}, nil, 0, 0, 0, 0)
	if entry.Cacheable {
		t.Error("referral (NS without SOA) must not be cacheable")
	}
}

func TestNodataWithSOAIsCacheable(t *testing.T) {
	soa := makeSOARR(300)
	entry := NewEntry("example.com", dns.TypeA, 0, nil, []dns.ResourceRecord{soa}, nil, 0, 0, 0, 0)
	if !entry.Cacheable {
		t.Error("NODATA with SOA must be cacheable (negative)")
	}
}

func TestNXDOMAINIsCacheable(t *testing.T) {
	entry := NewEntry("example.com", dns.TypeA, dns.RcodeNXDOMAIN, nil, nil, nil, 0, 0, 0, 0)
	if !entry.Cacheable {
		t.Error("NXDOMAIN must be cacheable")
	}
}

// TestMemoryCounterMapBounded verifies that spoofed-key floods cannot grow
// the fixed-window counter map beyond maxCounterEntries.
func TestMemoryCounterMapBounded(t *testing.T) {
	m := NewMemory(100, nil)
	defer m.Close()
	ctx := context.Background()

	for i := 0; i < maxCounterEntries+5000; i++ {
		key := "northstar:rate:" + strconv.Itoa(i)
		if _, err := m.Incr(ctx, key, time.Minute); err != nil {
			t.Fatal(err)
		}
	}

	m.countersMu.Lock()
	n := len(m.counters)
	m.countersMu.Unlock()
	if n > maxCounterEntries {
		t.Fatalf("counter map grew to %d entries, want <= %d", n, maxCounterEntries)
	}
}

func TestEntryCloneIsDeep(t *testing.T) {
	a := makeA("example.com", 300, "1.2.3.4")
	entry := NewEntry("example.com", dns.TypeA, 0, []dns.ResourceRecord{a}, nil, nil, 0, 0, 0, 0)

	c := entry.Clone()
	c.Answers[0].Name = "mutated.example.com"
	c.Answers[0].RData[0] = 9
	c.Answers = append(c.Answers, dns.ResourceRecord{Name: "extra"})

	if entry.Answers[0].Name != "example.com" {
		t.Errorf("clone mutation leaked into original name: %q", entry.Answers[0].Name)
	}
	if entry.Answers[0].RData[0] != 1 {
		t.Error("clone mutation leaked into original RData")
	}
	if len(entry.Answers) != 1 {
		t.Errorf("clone append leaked into original slice: %d records", len(entry.Answers))
	}
}
