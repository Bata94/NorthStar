package hooks

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/bata94/northstar/acl"
	"github.com/bata94/northstar/cache"
	"github.com/bata94/northstar/config"
	"github.com/bata94/northstar/dns"
	"github.com/bata94/northstar/filter"
	"github.com/bata94/northstar/metrics"
	"github.com/bata94/northstar/zone"
)

func writeListFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0644)
}

// TestConcurrentReloadVsQuery exercises the hot-reload paths (atomic hook
// state swaps) against concurrent query handling. Run with -race.
func TestConcurrentReloadVsQuery(t *testing.T) {
	// BlockingHook: ReloadFilter swaps filter/rpz atomically.
	blocklists := t.TempDir() + "/block.txt"
	allowlists := t.TempDir() + "/allow.txt"
	if err := writeListFile(blocklists, "ads.example.com\n"); err != nil {
		t.Fatal(err)
	}
	if err := writeListFile(allowlists, "ok.example.com\n"); err != nil {
		t.Fatal(err)
	}
	blocking, err := NewBlockingHook(struct {
		Enabled         bool
		Priority        int
		BlockAction     string
		SinkholeAddr    string
		Blocklists      []string
		Allowlists      []string
		BlocklistURLs   []config.BlocklistURLConfig
		DomainRPS       int
		RPZ             []struct{ Path, Action string }
		StatsEnabled    bool
		StatsMaxDomains int
		StatsMaxClients int
		StatsRetention  int
	}{
		Enabled:      true,
		Priority:     200,
		BlockAction:  "nxdomain",
		Blocklists:   []string{blocklists},
		Allowlists:   []string{allowlists},
		DomainRPS:    0,
		StatsEnabled: false,
	}, metrics.New(), context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer blocking.Close()

	// ACL hook: ReplaceRules swaps the rule set atomically.
	rs, err := acl.NewRuleSet([]config.ACLConfig{
		{Name: "any", Action: "allow"},
	})
	if err != nil {
		t.Fatal(err)
	}
	aclHook := NewAclHook(rs)

	// Authoritative hook: ReplaceZones swaps the zone set atomically.
	authZ, err := zone.ParseZoneConfig(config.ZoneConfig{
		Name: "local.example.",
		Records: []config.ZoneRecordConfig{
			{Name: "@", Type: "A", TTL: 300, IP: ptr("192.0.2.53")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	authHook := NewAuthoritativeHook([]*zone.Zone{authZ})

	// Forwarding zone hook.
	fwdHook := NewForwardingZoneHook([]config.ForwardingZoneConfig{
		{Domain: "fwd.example", Upstreams: []string{"u1"}, Mode: "forward-only"},
	})

	mem := cache.NewMemory(100, nil)
	defer mem.Close()

	send := func([]byte) error { return nil }

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Query workers hammer the hooks.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				req := &dns.Message{Questions: []dns.Question{{Name: "ads.example.com", Type: dns.TypeA, Class: 1}}}
				ctx := &Context{
					Ctx:      context.Background(),
					Request:  req,
					ClientIP: "192.0.2.10",
					Network:  "udp",
					Cache:    mem,
					Send:     send,
				}
				_ = blocking.Handle(ctx)
				_ = aclHook.Handle(ctx)
				_ = authHook.Handle(ctx)
				_ = fwdHook.Handle(ctx)
			}
		}()
	}

	// Reload workers swap the state.
	var reloadWg sync.WaitGroup
	reloadWg.Add(2)
	go func() {
		defer reloadWg.Done()
		for i := 0; i < 50; i++ {
			_ = blocking.ReloadFilter()
			_, _ = filter.NewFilter([]string{blocklists}, []string{allowlists})
		}
	}()
	go func() {
		defer reloadWg.Done()
		for i := 0; i < 50; i++ {
			newRS, err := acl.NewRuleSet([]config.ACLConfig{{Name: "any", Action: "allow"}})
			if err != nil {
				t.Error(err)
				return
			}
			aclHook.ReplaceRules(newRS)
			newZ, err := zone.ParseZoneConfig(config.ZoneConfig{
				Name:    "local.example.",
				Records: []config.ZoneRecordConfig{{Name: "@", Type: "A", TTL: 300, IP: ptr("192.0.2.53")}},
			})
			if err != nil {
				t.Error(err)
				return
			}
			authHook.ReplaceZones([]*zone.Zone{newZ})
			fwdHook.ReplaceZones([]config.ForwardingZoneConfig{
				{Domain: "fwd.example", Upstreams: []string{"u1"}, Mode: "forward-first"},
			})
		}
	}()
	reloadWg.Wait()
	close(stop)
	wg.Wait()
}
