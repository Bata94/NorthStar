// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package hooks

import (
	"log/slog"
	"strings"

	"github.com/bata94/northstar/dns"
)

type QMinimizerPreHook struct {
	enabled    bool
	priority   int
	keepLabels int
}

type QMinimizerPostHook struct {
	enabled  bool
	priority int
}

func NewQMinimizerHooks(enabled bool, prePriority, postPriority, keepLabels int) (*QMinimizerPreHook, *QMinimizerPostHook) {
	if keepLabels < 2 {
		keepLabels = 2
	}
	return &QMinimizerPreHook{
		enabled:    enabled,
		priority:   prePriority,
		keepLabels: keepLabels,
	}, &QMinimizerPostHook{
		enabled:  enabled,
		priority: postPriority,
	}
}

func (h *QMinimizerPreHook) Name() string  { return "qminimizer" }
func (h *QMinimizerPreHook) Priority() int { return h.priority }
func (h *QMinimizerPreHook) Enabled() bool { return h.enabled }

func (h *QMinimizerPreHook) Lifecycle() Lifecycle {
	return PreResolve
}

// Handle performs RFC 7816-style progressive QNAME minimization. For a query
// such as a.b.example.com it asks the upstream for NS records at each suffix
// starting at keepLabels labels (example.com, b.example.com), and leaves the
// full query name untouched so the resolver's final lookup still returns the
// correct records. An NXDOMAIN during the walk is an RFC 8020 "NXDOMAIN cut"
// and answers the client immediately.
func (h *QMinimizerPreHook) Handle(ctx *Context) error {
	if !h.enabled || len(ctx.Request.Questions) == 0 || ctx.ResolveFunc == nil {
		return nil
	}

	q := &ctx.Request.Questions[0]
	original := q.Name
	trailingDot := strings.HasSuffix(original, ".")
	labels := strings.Split(strings.TrimSuffix(original, "."), ".")
	if len(labels) <= h.keepLabels {
		return nil
	}

	for keep := h.keepLabels; keep < len(labels); keep++ {
		if ctx.Ctx != nil && ctx.Ctx.Err() != nil {
			return nil
		}
		suffix := strings.Join(labels[len(labels)-keep:], ".")
		if trailingDot {
			suffix += "."
		}

		entry, err := ctx.ResolveFunc(ctx.Ctx, suffix, dns.TypeNS)
		if err != nil {
			// Minimization is best-effort: on an upstream failure fall back to
			// the ordinary full-name resolution instead of failing the query.
			slog.Debug("QNAME minimization lookup failed", "domain", suffix, "error", err)
			return nil
		}
		if entry != nil && entry.RCode == dns.RcodeNXDOMAIN {
			if ctx.Send != nil {
				resp := dns.BuildErrorResponse(ctx.Request, dns.RcodeNXDOMAIN, ctx.Request.MaxPayload())
				if err := ctx.Send(resp.Pack()); err != nil {
					slog.Error("Error writing NXDOMAIN response", "error", err)
				}
			}
			return ErrHookStop
		}
	}
	return nil
}

// QMinimizerPostHook is retained for configuration compatibility. Progressive
// minimization never rewrites the question, so there are no names to restore.
func (h *QMinimizerPostHook) Name() string  { return "qminimizer-restore" }
func (h *QMinimizerPostHook) Priority() int { return h.priority }
func (h *QMinimizerPostHook) Enabled() bool { return h.enabled }

func (h *QMinimizerPostHook) Lifecycle() Lifecycle {
	return PostResolve
}

func (h *QMinimizerPostHook) Handle(ctx *Context) error {
	if !h.enabled {
		return nil
	}
	original := ctx.QMinOriginal
	if original == "" {
		return nil
	}

	var minimized string
	if len(ctx.Request.Questions) > 0 {
		minimized = ctx.Request.Questions[0].Name
		ctx.Request.Questions[0].Name = original
	}

	if ctx.Entry == nil || minimized == "" || minimized == original {
		return nil
	}

	// Rewrite record names from the minimized name back to the original
	// on a deep clone: the entry may already live in the cache, so the
	// cached copy must not be mutated.
	entry := ctx.Entry.Clone()
	changed := false
	for _, rrs := range [][]dns.ResourceRecord{entry.Answers, entry.Authorities, entry.Additionals} {
		for i := range rrs {
			if rrs[i].Name == minimized {
				rrs[i].Name = original
				changed = true
			}
		}
	}
	if changed {
		ctx.Entry = entry
	}
	return nil
}
