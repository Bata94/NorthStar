package hooks

import (
	"context"
	"testing"

	"github.com/bata94/northstar/cache"
	"github.com/bata94/northstar/dns"
)

func TestDns64DoesNotMutateSharedEntry(t *testing.T) {
	// The AAAA entry (NODATA-style, no AAAA records) is what the hook
	// synthesizes into. The A records come from the cache, as in the real
	// PostResolve flow.
	entry := cache.NewEntry("example.com", dns.TypeAAAA, 0, nil,
		[]dns.ResourceRecord{{Name: "example.com", Type: dns.TypeSOA, Class: 1, TTL: 300,
			RDLength: 22, RData: make([]byte, 22)}},
		nil, 0, 0, 0, 0)

	mem := cache.NewMemory(100, nil)
	defer mem.Close()
	aEntry := cache.NewEntry("example.com", dns.TypeA, 0,
		[]dns.ResourceRecord{{Name: "example.com", Type: dns.TypeA, Class: 1, TTL: 300,
			RDLength: 4, RData: []byte{192, 0, 2, 1}}},
		nil, nil, 0, 0, 0, 0)
	if err := mem.Set(context.Background(), aEntry); err != nil {
		t.Fatal(err)
	}

	h := NewDns64Hook(true, 500, "64:ff9b::/96")
	req := &dns.Message{Questions: []dns.Question{{Name: "example.com", Type: dns.TypeAAAA, Class: 1}}}
	ctx := &Context{
		Ctx:     context.Background(),
		Request: req,
		Entry:   entry,
		Cache:   mem,
	}

	if err := h.Handle(ctx); err != nil {
		t.Fatal(err)
	}

	// The cached entry must not be polluted with the synthetic AAAA.
	if len(entry.Answers) != 0 {
		t.Fatalf("cached entry mutated: %d answers, want 0", len(entry.Answers))
	}

	// The context entry is replaced by a clone carrying the synthetic AAAA.
	if ctx.Entry == entry {
		t.Fatal("expected ctx.Entry to be replaced by a clone")
	}
	if len(ctx.Entry.Answers) != 1 {
		t.Fatalf("expected 1 answer on clone (synthetic AAAA), got %d", len(ctx.Entry.Answers))
	}
	synth := ctx.Entry.Answers[0]
	if synth.Type != dns.TypeAAAA || len(synth.RData) != 16 {
		t.Fatalf("expected synthetic AAAA, got %+v", synth)
	}
	// 64:ff9b::/96 synthesis: prefix 64:ff9b:: + embedded v4.
	want := []byte{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1}
	for i := range want {
		if synth.RData[i] != want[i] {
			t.Fatalf("synthetic AAAA RData = %v, want %v", synth.RData, want)
		}
	}
}
