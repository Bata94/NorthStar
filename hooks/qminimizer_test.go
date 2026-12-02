package hooks

import (
	"context"
	"testing"

	"github.com/bata94/northstar/cache"
	"github.com/bata94/northstar/dns"
)

func TestQMinimizerProgressiveLookups(t *testing.T) {
	hpre, _ := NewQMinimizerHooks(true, 300, 301, 2)

	var queries []string
	ctx := &Context{
		Ctx: context.Background(),
		Request: &dns.Message{
			Questions: []dns.Question{{Name: "a.b.c.example.com.", Type: dns.TypeA, Class: 1}},
		},
		ResolveFunc: func(_ context.Context, domain string, qtype uint16) (*cache.Entry, error) {
			queries = append(queries, domain)
			return &cache.Entry{RCode: dns.RcodeSuccess}, nil
		},
	}

	if err := hpre.Handle(ctx); err != nil {
		t.Fatal(err)
	}

	want := []string{"example.com.", "c.example.com.", "b.c.example.com."}
	if len(queries) != len(want) {
		t.Fatalf("queries = %v, want %v", queries, want)
	}
	for i := range want {
		if queries[i] != want[i] {
			t.Fatalf("queries = %v, want %v", queries, want)
		}
	}

	// The main resolution must still see the original name.
	if got := ctx.Request.Questions[0].Name; got != "a.b.c.example.com." {
		t.Fatalf("question rewritten to %q", got)
	}
}

func TestQMinimizerShortNameSkipsWalk(t *testing.T) {
	hpre, _ := NewQMinimizerHooks(true, 300, 301, 2)

	called := false
	ctx := &Context{
		Ctx: context.Background(),
		Request: &dns.Message{
			Questions: []dns.Question{{Name: "example.com.", Type: dns.TypeA, Class: 1}},
		},
		ResolveFunc: func(context.Context, string, uint16) (*cache.Entry, error) {
			called = true
			return nil, nil
		},
	}
	if err := hpre.Handle(ctx); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("expected no intermediate lookups for a two-label name")
	}
}

func TestQMinimizerNXDOMAINCut(t *testing.T) {
	hpre, _ := NewQMinimizerHooks(true, 300, 301, 2)

	sent := false
	ctx := &Context{
		Ctx: context.Background(),
		Request: &dns.Message{
			Header:    dns.Header{ID: 7, QDCount: 1},
			Questions: []dns.Question{{Name: "www.doesnotexist.example.", Type: dns.TypeA, Class: 1}},
		},
		ResolveFunc: func(_ context.Context, domain string, _ uint16) (*cache.Entry, error) {
			if domain == "doesnotexist.example." {
				return &cache.Entry{RCode: dns.RcodeNXDOMAIN}, nil
			}
			return &cache.Entry{RCode: dns.RcodeSuccess}, nil
		},
		Send: func(b []byte) error {
			sent = true
			var msg dns.Message
			if err := msg.Parse(b); err != nil {
				t.Fatalf("bad response: %v", err)
			}
			if msg.Header.Flags&dns.RcodeMask != dns.RcodeNXDOMAIN {
				t.Fatalf("rcode = %d, want NXDOMAIN", msg.Header.Flags&dns.RcodeMask)
			}
			return nil
		},
	}

	if err := hpre.Handle(ctx); err != ErrHookStop {
		t.Fatalf("expected ErrHookStop, got %v", err)
	}
	if !sent {
		t.Fatal("expected an NXDOMAIN response to be sent")
	}
}

func TestQMinimizerResolveErrorFallsThrough(t *testing.T) {
	hpre, _ := NewQMinimizerHooks(true, 300, 301, 2)

	ctx := &Context{
		Ctx: context.Background(),
		Request: &dns.Message{
			Questions: []dns.Question{{Name: "a.b.example.com.", Type: dns.TypeA, Class: 1}},
		},
		ResolveFunc: func(context.Context, string, uint16) (*cache.Entry, error) {
			return nil, context.DeadlineExceeded
		},
	}
	if err := hpre.Handle(ctx); err != nil {
		t.Fatalf("expected fall-through, got %v", err)
	}
}

func TestQMinimizerDisabled(t *testing.T) {
	hpre, hpost := NewQMinimizerHooks(false, 300, 301, 2)

	if hpre.Enabled() {
		t.Fatal("expected disabled")
	}
	if hpost.Enabled() {
		t.Fatal("expected disabled")
	}
}

func TestQMinimizerPreservesCustomLabels(t *testing.T) {
	hpre, _ := NewQMinimizerHooks(true, 300, 301, 3)

	var queries []string
	ctx := &Context{
		Ctx: context.Background(),
		Request: &dns.Message{
			Questions: []dns.Question{{Name: "a.b.c.example.com", Type: dns.TypeA, Class: 1}},
		},
		ResolveFunc: func(_ context.Context, domain string, _ uint16) (*cache.Entry, error) {
			queries = append(queries, domain)
			return &cache.Entry{RCode: dns.RcodeSuccess}, nil
		},
	}

	if err := hpre.Handle(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"c.example.com", "b.c.example.com"}
	if len(queries) != len(want) {
		t.Fatalf("queries = %v, want %v", queries, want)
	}
	for i := range want {
		if queries[i] != want[i] {
			t.Fatalf("queries = %v, want %v", queries, want)
		}
	}
}

func TestQMinimizerNoQuestions(t *testing.T) {
	hpre, _ := NewQMinimizerHooks(true, 300, 301, 2)

	req := &dns.Message{}
	ctx := &Context{Request: req}

	if err := hpre.Handle(ctx); err != nil {
		t.Fatal(err)
	}
}
