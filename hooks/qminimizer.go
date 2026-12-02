// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package hooks

import (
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

func (h *QMinimizerPreHook) Handle(ctx *Context) error {
	if !h.enabled || len(ctx.Request.Questions) == 0 {
		return nil
	}
	q := &ctx.Request.Questions[0]
	original := q.Name

	labels := strings.Split(strings.TrimSuffix(original, "."), ".")
	if len(labels) <= h.keepLabels {
		return nil
	}

	// Record the original name on the request context; the Post hook
	// restores it. No global map, so failed/SERVFAIL queries leak nothing.
	ctx.QMinOriginal = original
	q.Name = strings.Join(labels[len(labels)-h.keepLabels:], ".")
	return nil
}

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
