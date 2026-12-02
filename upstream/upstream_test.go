package upstream

import (
	"context"
	"net"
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

func TestMatchDomain(t *testing.T) {
	exact := conditionalRoute{pattern: "example.com", labels: splitDomain("example.com")}
	wildcard := conditionalRoute{pattern: "*.example.com", labels: splitDomain("example.com"), wildcard: true}

	tests := []struct {
		domain string
		route  conditionalRoute
		want   bool
	}{
		{"example.com", exact, true},
		{"example.com.", exact, true},
		{"EXAMPLE.COM.", exact, true},
		{"www.example.com", exact, false},
		{"badexample.com", exact, false},
		{"www.example.com", wildcard, true},
		{"a.b.example.com", wildcard, true},
		{"example.com", wildcard, false},
		{"badexample.com", wildcard, false},
		{"example.com.evil", wildcard, false},
	}
	for _, tt := range tests {
		if got := matchDomain(tt.domain, tt.route); got != tt.want {
			t.Errorf("matchDomain(%q, %q) = %v, want %v", tt.domain, tt.route.pattern, got, tt.want)
		}
	}
}

func TestConditionalRouteSelection(t *testing.T) {
	cfg := &config.Config{
		Upstreams: []config.UpstreamConfig{
			{Name: "default", Address: "192.0.2.1:53", Priority: 0},
			{Name: "internal", Address: "192.0.2.2:53", Priority: 10},
		},
		ConditionalRoutes: []config.ConditionalRouteConfig{
			{Domain: "*.corp.example", Upstream: "internal"},
			{Domain: "exact.example", Upstream: "internal"},
		},
		UpstreamPoolSize: 2,
		UpstreamPoolIdle: 30,
	}
	g, err := NewGroup(cfg, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	ctx := context.Background()
	selected := g.SelectN(ctx, "host.corp.example.", 1)
	if len(selected) != 1 || selected[0].Name != "internal" {
		t.Fatalf("wildcard route selected %v, want internal", selected)
	}

	selected = g.SelectN(ctx, "EXACT.example.", 1)
	if len(selected) != 1 || selected[0].Name != "internal" {
		t.Fatalf("exact route selected %v, want internal", selected)
	}

	selected = g.SelectN(ctx, "public.example.", 2)
	if len(selected) != 2 || selected[0].Name != "default" {
		t.Fatalf("default selection = %v, want default first", selected)
	}

	// An unhealthy route target falls back to the general pool.
	g.byName["internal"].healthy.Store(false)
	selected = g.SelectN(ctx, "host.corp.example.", 1)
	if len(selected) != 1 || selected[0].Name != "default" {
		t.Fatalf("unhealthy route selected %v, want default fallback", selected)
	}
}

func TestHealthProbePromotesAndDemotes(t *testing.T) {
	// A UDP listener that returns a 12-byte header is enough for the probe.
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	go func() {
		buf := make([]byte, 512)
		for {
			_, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := conn.WriteTo(make([]byte, 12), addr); err != nil {
				return
			}
		}
	}()

	cfg := &config.Config{
		Upstreams: []config.UpstreamConfig{
			{
				Name:           "probe",
				Address:        conn.LocalAddr().String(),
				HealthCheck:    true,
				HealthInterval: 1,
				HealthTimeout:  1,
				MaxFails:       2,
			},
		},
		UpstreamPoolSize: 2,
		UpstreamPoolIdle: 30,
	}
	g, err := NewGroup(cfg, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	u := g.GetByName("probe")
	hc := &HealthChecker{upstream: u, stopCh: make(chan struct{})}

	hc.probe()
	if !u.IsHealthy() {
		t.Fatal("expected successful probe to keep upstream healthy")
	}
	if u.FailCount() != 0 {
		t.Fatalf("fail count = %d, want 0", u.FailCount())
	}

	// Point at a closed port: two consecutive failures should demote.
	_ = conn.Close()
	hc.probe()
	hc.probe()
	if u.IsHealthy() {
		t.Fatal("expected upstream to be demoted after max fails")
	}

	// A later success promotes it again.
	conn2, err := net.ListenPacket("udp", u.Config.Address)
	if err != nil {
		t.Skipf("cannot rebind probe address: %v", err)
	}
	defer func() { _ = conn2.Close() }()
	go func() {
		buf := make([]byte, 512)
		for {
			_, addr, err := conn2.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := conn2.WriteTo(make([]byte, 12), addr); err != nil {
				return
			}
		}
	}()
	hc.probe()
	if !u.IsHealthy() {
		t.Fatal("expected probe success to promote upstream")
	}
}
