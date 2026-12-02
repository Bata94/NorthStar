// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package config

import (
	"os"
	"testing"
)

func TestLoadRejectsAPIWithoutKey(t *testing.T) {
	clearEnv()
	defer clearEnv()
	_ = os.Setenv("NORTHSTAR_API_ENABLE", "true")

	if _, err := Load(); err == nil {
		t.Error("expected error when API is enabled without an API key")
	}
}

func TestLoadAcceptsAPIWithKey(t *testing.T) {
	clearEnv()
	defer clearEnv()
	_ = os.Setenv("NORTHSTAR_API_ENABLE", "true")
	_ = os.Setenv("NORTHSTAR_API_KEY", "secret")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.APIEnable || cfg.APIKey != "secret" {
		t.Errorf("API config = %+v, want enabled with key", cfg)
	}
}

func TestRebindingEnvOverrides(t *testing.T) {
	clearEnv()
	defer clearEnv()
	_ = os.Setenv("NORTHSTAR_REBINDING_ENABLED", "true")
	_ = os.Setenv("NORTHSTAR_REBINDING_ACTION", "filter")
	_ = os.Setenv("NORTHSTAR_REBINDING_NETWORKS", "127.0.0.0/8, ::1/128")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.Rebinding.Enabled {
		t.Error("rebinding should be enabled")
	}
	if cfg.Rebinding.Action != "filter" {
		t.Errorf("action = %q, want filter", cfg.Rebinding.Action)
	}
	if len(cfg.Rebinding.Networks) != 2 {
		t.Errorf("networks = %v, want 2 entries", cfg.Rebinding.Networks)
	}

	policy, err := ParseRebindingPolicy(cfg.Rebinding)
	if err != nil {
		t.Fatalf("ParseRebindingPolicy: %v", err)
	}
	if policy == nil || len(policy.Networks) != 2 {
		t.Fatalf("policy = %+v, want 2 parsed networks", policy)
	}
}

func TestParseRebindingPolicyInvalid(t *testing.T) {
	if _, err := ParseRebindingPolicy(RebindingConfig{Enabled: true, Action: "bogus"}); err == nil {
		t.Error("expected error for invalid action")
	}
	if _, err := ParseRebindingPolicy(RebindingConfig{Enabled: true, Networks: []string{"not-a-cidr"}}); err == nil {
		t.Error("expected error for invalid CIDR")
	}
	if p, err := ParseRebindingPolicy(RebindingConfig{Enabled: false, Action: "bogus"}); err != nil || p != nil {
		t.Errorf("disabled policy = (%+v, %v), want (nil, nil)", p, err)
	}
}

func TestDefaultRebindingPolicyParses(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	policy, err := ParseRebindingPolicy(cfg.Rebinding)
	if err != nil {
		t.Fatalf("default rebinding policy invalid: %v", err)
	}
	if policy == nil || !policy.Enabled {
		t.Fatal("default rebinding policy should be enabled")
	}
	if len(policy.Networks) != len(DefaultRebindingNetworks) {
		t.Errorf("parsed %d networks, want %d", len(policy.Networks), len(DefaultRebindingNetworks))
	}
}
