package hooks

import (
	"log/slog"
	"strings"
	"sync/atomic"

	"github.com/bata94/northstar/config"
	"github.com/bata94/northstar/dns"
)

type ForwardingZoneHook struct {
	enabled atomic.Bool
	zones   atomic.Pointer[[]config.ForwardingZoneConfig]
}

func NewForwardingZoneHook(zones []config.ForwardingZoneConfig) *ForwardingZoneHook {
	h := &ForwardingZoneHook{}
	zonesCopy := make([]config.ForwardingZoneConfig, len(zones))
	copy(zonesCopy, zones)
	h.zones.Store(&zonesCopy)
	h.enabled.Store(len(zones) > 0)
	return h
}

func (h *ForwardingZoneHook) ReplaceZones(zones []config.ForwardingZoneConfig) {
	zonesCopy := make([]config.ForwardingZoneConfig, len(zones))
	copy(zonesCopy, zones)
	h.zones.Store(&zonesCopy)
	h.enabled.Store(len(zones) > 0)
}

func (h *ForwardingZoneHook) Name() string         { return "forwarding_zone" }
func (h *ForwardingZoneHook) Lifecycle() Lifecycle { return PreResolve }
func (h *ForwardingZoneHook) Priority() int        { return 55 }
func (h *ForwardingZoneHook) Enabled() bool        { return h.enabled.Load() }

func (h *ForwardingZoneHook) Handle(ctx *Context) error {
	if !h.enabled.Load() || len(ctx.Request.Questions) == 0 {
		return nil
	}

	q := ctx.Request.Questions[0]
	domain := strings.TrimSuffix(q.Name, ".")

	if q.Type == dns.TypeAXFR || q.Type == dns.TypeIXFR {
		return nil
	}

	zones := h.zones.Load()
	if zones == nil {
		return nil
	}
	for _, z := range *zones {
		if !matchForwardingZone(domain, z.Domain) {
			continue
		}
		if len(z.Upstreams) == 0 {
			continue
		}

		slog.Debug("Forwarding zone match",
			"domain", q.Name,
			"zone", z.Domain,
			"upstreams", z.Upstreams,
			"mode", z.Mode,
		)

		ctx.PreferredUpstream = z.Upstreams[0]

		if z.Mode == "forward-only" {
			ctx.ForwardOnly = true
		}

		return nil
	}

	return nil
}

func matchForwardingZone(domain, zoneDomain string) bool {
	domain = strings.TrimSuffix(domain, ".")
	zoneDomain = strings.TrimSuffix(zoneDomain, ".")
	if domain == zoneDomain {
		return true
	}
	if strings.HasSuffix(domain, "."+zoneDomain) {
		return true
	}
	return false
}
