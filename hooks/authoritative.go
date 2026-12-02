package hooks

import (
	"log/slog"
	"strconv"
	"sync/atomic"

	"github.com/bata94/northstar/dns"
	"github.com/bata94/northstar/zone"
)

type AuthoritativeHook struct {
	zoneSet atomic.Pointer[zone.Set]
	enabled atomic.Bool
}

func NewAuthoritativeHook(zones []*zone.Zone) *AuthoritativeHook {
	h := &AuthoritativeHook{}
	h.zoneSet.Store(zone.NewSet(zones))
	h.enabled.Store(len(zones) > 0)
	return h
}

func (h *AuthoritativeHook) ZoneSet() *zone.Set { return h.zoneSet.Load() }
func (h *AuthoritativeHook) ReplaceZones(zones []*zone.Zone) {
	oldSet := h.zoneSet.Load()
	var oldZones []*zone.Zone
	if oldSet != nil {
		oldZones = oldSet.Zones()

		for _, newZ := range zones {
			for _, oldZ := range oldZones {
				if oldZ.Name != newZ.Name {
					continue
				}
				oldSOA := oldZ.SOA()
				newSOA := newZ.SOA()
				if oldSOA == nil || newSOA == nil {
					continue
				}
				if oldSOA.Serial == newSOA.Serial {
					if oldZ.History != nil {
						newZ.History = oldZ.History.Copy()
					}
					break
				}
				history := zone.NewZoneHistory(5)
				if oldZ.History != nil {
					history = oldZ.History.Copy()
				}
				history.Snapshot(oldSOA.Serial, oldZ.Records)
				newZ.History = history
				break
			}
		}
	}

	h.zoneSet.Store(zone.NewSet(zones))
	h.enabled.Store(len(zones) > 0)

	// Stop rollover goroutines for zones that were dropped or replaced; the
	// new zone objects own their own state machines.
	for _, oldZ := range oldZones {
		kept := false
		for _, newZ := range zones {
			if newZ == oldZ {
				kept = true
				break
			}
		}
		if !kept && oldZ.Rollover != nil {
			oldZ.Rollover.Stop()
		}
	}
}

func (h *AuthoritativeHook) Name() string         { return "authoritative" }
func (h *AuthoritativeHook) Lifecycle() Lifecycle { return PreResolve }

// Priority 160 places authoritative serving after ACL evaluation (150) and
// rate limiting (100), so local zones are subject to ACLs and rate limits
// but stay exempt from blocklists (200).
func (h *AuthoritativeHook) Priority() int { return 160 }
func (h *AuthoritativeHook) Enabled() bool { return h.enabled.Load() }

func (h *AuthoritativeHook) Handle(ctx *Context) error {
	if !h.enabled.Load() || len(ctx.Request.Questions) == 0 {
		return nil
	}

	q := ctx.Request.Questions[0]
	domain := q.Name

	zset := h.zoneSet.Load()
	if zset == nil {
		return nil
	}
	z := zset.Lookup(domain)
	if z == nil {
		return nil
	}

	if ctx.Metrics != nil {
		ctx.Metrics.ZoneQueriesTotal.WithLabelValues(z.Name, strconv.Itoa(int(q.Type))).Inc()
	}

	slog.Debug("Serving from authoritative zone", "domain", domain, "type", q.Type, "zone", z.Name)

	var resp *dns.Message
	switch q.Type {
	case dns.TypeAXFR, dns.TypeIXFR:
		// Zone transfers are denied by default: they require the client
		// IP to match the zone's allow_transfer CIDRs.
		if !z.AllowTransfer(ctx.ClientIP) {
			slog.Warn("Zone transfer denied", "zone", z.Name, "client", ctx.ClientIP, "type", q.Type)
			resp = zone.BuildRefusedResponse(ctx.Request)
			break
		}
		if q.Type == dns.TypeIXFR {
			msgs, doAXFR := zone.BuildIXFRMessages(z, ctx.Request)
			if doAXFR {
				msgs = zone.BuildAXFRMessages(z, ctx.Request)
			}
			if msgs == nil {
				resp = zone.BuildRefusedResponse(ctx.Request)
			} else {
				for _, m := range msgs {
					packed := m.Pack()
					if err := ctx.Send(packed); err != nil {
						slog.Error("Error writing IXFR response", "error", err)
						return err
					}
				}
				return ErrHookStop
			}
		} else {
			msgs := zone.BuildAXFRMessages(z, ctx.Request)
			if msgs == nil {
				resp = zone.BuildRefusedResponse(ctx.Request)
			} else {
				for _, m := range msgs {
					packed := m.Pack()
					if err := ctx.Send(packed); err != nil {
						slog.Error("Error writing AXFR response", "error", err)
						return err
					}
				}
				return ErrHookStop
			}
		}
	default:
		if viewRecords, found := z.LookupInView(ctx.ClientIP, domain, q.Type); found {
			resp = zone.BuildViewResponse(ctx.Request, z, domain, q.Type, viewRecords)
		} else {
			resp = zone.BuildResponse(ctx.Request, z, domain, q.Type)
		}
		resp = zone.AttachDNSSEC(z, resp, ctx.Request, z.SigningKeyForDNSSEC())
	}

	packed := resp.Pack()
	if err := ctx.Send(packed); err != nil {
		slog.Error("Error writing authoritative response", "error", err)
	}

	return ErrHookStop
}
