package upstream

import (
	"context"
	"testing"

	"github.com/bata94/northstar/config"
	"github.com/bata94/northstar/metrics"
)

func testCfg(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		Upstreams: []config.UpstreamConfig{
			{Name: "u1", Address: "8.8.8.8:53"},
			{Name: "u2", Address: "1.1.1.1:53"},
		},
		UpstreamPoolSize: 4,
		UpstreamPoolIdle: 30,
	}
}

// TestReloadConfigKeepsUnchangedUpstreams verifies that reloading an
// identical config does not recreate upstream objects (which would reset
// pools and health state). This regresses the *bool pointer comparison
// that made HTTP2Enabled always appear changed.
func TestReloadConfigKeepsUnchangedUpstreams(t *testing.T) {
	cfg := testCfg(t)
	g, err := NewGroup(cfg, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	before := make(map[string]*Upstream)
	for _, u := range g.Upstreams() {
		before[u.Name] = u
	}
	if len(before) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(before))
	}

	// Reload with a fresh config that has HTTP2Enabled == nil (as config
	// parsing produces) — must not recreate the upstreams.
	reloadCfg := &config.Config{
		Upstreams: []config.UpstreamConfig{
			{Name: "u1", Address: "8.8.8.8:53"},
			{Name: "u2", Address: "1.1.1.1:53"},
		},
	}
	if err := g.ReloadConfig(reloadCfg); err != nil {
		t.Fatal(err)
	}

	for _, u := range g.Upstreams() {
		if before[u.Name] != u {
			t.Errorf("upstream %q was recreated on identical reload", u.Name)
		}
	}
}

// TestReloadConfigRecreatesChangedUpstream verifies that a changed
// address actually recreates the upstream object.
func TestReloadConfigRecreatesChangedUpstream(t *testing.T) {
	cfg := testCfg(t)
	g, err := NewGroup(cfg, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	before := g.Upstreams()[0]

	reloadCfg := &config.Config{
		Upstreams: []config.UpstreamConfig{
			{Name: "u1", Address: "9.9.9.9:53"},
			{Name: "u2", Address: "1.1.1.1:53"},
		},
	}
	if err := g.ReloadConfig(reloadCfg); err != nil {
		t.Fatal(err)
	}

	after := g.GetByName("u1")
	if after == nil {
		t.Fatal("u1 missing after reload")
	}
	if after == before {
		t.Error("changed upstream must be recreated")
	}
}

// TestReloadConfigDefaultsNewUpstreams verifies that upstreams added via
// reload (e.g., through the API) get working defaults instead of zero
// health intervals and timeouts.
func TestReloadConfigDefaultsNewUpstreams(t *testing.T) {
	cfg := testCfg(t)
	g, err := NewGroup(cfg, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	reloadCfg := &config.Config{
		Upstreams: []config.UpstreamConfig{
			{Name: "u1", Address: "8.8.8.8:53"},
			{Name: "u2", Address: "1.1.1.1:53"},
			{Name: "u3", Address: "9.9.9.9:53"},
		},
	}
	if err := g.ReloadConfig(reloadCfg); err != nil {
		t.Fatal(err)
	}

	u3 := g.GetByName("u3")
	if u3 == nil {
		t.Fatal("u3 missing")
	}
	if u3.Config.Timeout != 5 || u3.Config.MaxFails != 3 || u3.Config.HealthInterval != 30 {
		t.Errorf("u3 defaults not applied: %+v", u3.Config)
	}
}

func TestStartHealthChecksStopsPrevious(t *testing.T) {
	cfg := &config.Config{
		Upstreams: []config.UpstreamConfig{
			{Name: "u1", Address: "127.0.0.1:1", HealthCheck: true, HealthInterval: 1},
		},
	}
	g, err := NewGroup(cfg, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	ctx := context.Background()
	g.StartHealthChecks(ctx, metrics.New())
	if n := len(g.healthCheckers); n != 1 {
		t.Fatalf("expected 1 checker after first start, got %d", n)
	}
	first := g.healthCheckers[0]

	g.StartHealthChecks(ctx, metrics.New())
	if n := len(g.healthCheckers); n != 1 {
		t.Fatalf("expected 1 checker after restart (old stopped), got %d", n)
	}
	second := g.healthCheckers[0]
	if first == second {
		t.Error("expected a fresh checker instance on restart")
	}
	select {
	case <-first.stopCh:
	default:
		t.Error("previous checker was not stopped")
	}
}
