// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bata94/northstar/config"
)

func testServer(cfg *config.Config) *Server {
	return &Server{cfg: cfg}
}

// TestHandleReloadUsesSharedCallback verifies that the API /reload endpoint
// goes through the shared reload callback (which rebuilds the runtime,
// pipeline, zones and ACLs) instead of only re-reading the config file.
func TestHandleReloadUsesSharedCallback(t *testing.T) {
	initial := &config.Config{APIKey: "secret"}
	s := &Server{cfg: initial}

	called := 0
	updated := &config.Config{APIKey: "secret", ACLs: []config.ACLConfig{
		{Name: "new-rule", Action: "refuse", Zone: "blocked.example"},
	}}
	s.reload = func() (*config.Config, error) {
		called++
		return updated, nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/reload", nil)
	rr := httptest.NewRecorder()
	s.handleReload(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if called != 1 {
		t.Errorf("reload callback called %d times, want 1", called)
	}
	if s.cfg != updated {
		t.Error("API server did not adopt the reloaded config")
	}
}

func TestHandleReloadPropagatesError(t *testing.T) {
	s := &Server{cfg: &config.Config{APIKey: "secret"}}
	s.reload = func() (*config.Config, error) {
		return nil, errors.New("boom")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/reload", nil)
	rr := httptest.NewRecorder()
	s.handleReload(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rr.Code)
	}
}

func TestAuthMissingKey(t *testing.T) {
	s := testServer(&config.Config{APIKey: "secret"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rr := httptest.NewRecorder()
	s.auth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
}

func TestAuthWrongKey(t *testing.T) {
	s := testServer(&config.Config{APIKey: "secret"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.Header.Set("X-API-Key", "wrong")
	rr := httptest.NewRecorder()
	s.auth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
}

func TestAuthCorrectKeyHeader(t *testing.T) {
	s := testServer(&config.Config{APIKey: "secret"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.Header.Set("X-API-Key", "secret")
	rr := httptest.NewRecorder()
	s.auth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
}

// TestAuthQueryParamRejected verifies that the ?api_key= query parameter is
// no longer accepted (it leaked credentials into logs/proxies).
func TestAuthQueryParamRejected(t *testing.T) {
	s := testServer(&config.Config{APIKey: "secret"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/status?api_key=secret", nil)
	rr := httptest.NewRecorder()
	s.auth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (query param must be rejected)", rr.Code)
	}
}

// TestAuthFailClosedNoKey verifies that with an empty API key the middleware
// fails closed instead of allowing unauthenticated access.
func TestAuthFailClosedNoKey(t *testing.T) {
	s := testServer(&config.Config{APIKey: ""})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rr := httptest.NewRecorder()
	s.auth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (fail closed)", rr.Code)
	}
}

func TestHandleConfigRedactsSecrets(t *testing.T) {
	s := testServer(&config.Config{
		APIKey: "topsecret",
		Upstreams: []config.UpstreamConfig{
			{Name: "u1", Address: "8.8.8.8:53", HTTPProxyAuth: "user:pass"},
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	rr := httptest.NewRecorder()
	s.handleConfig(rr, req)

	body := rr.Body.String()
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if contains(body, "topsecret") {
		t.Error("API key leaked in /api/v1/config response")
	}
	if contains(body, "user:pass") {
		t.Error("proxy credentials leaked in /api/v1/config response")
	}
	// Redaction must not corrupt the live config.
	if s.cfg.Upstreams[0].HTTPProxyAuth != "user:pass" {
		t.Error("handleConfig mutated the live config's proxy credentials")
	}
	if s.cfg.APIKey != "topsecret" {
		t.Error("handleConfig mutated the live API key")
	}
}

func TestValidateUpstreamInput(t *testing.T) {
	tests := []struct {
		name    string
		uc      config.UpstreamConfig
		wantErr bool
	}{
		{"valid plain", config.UpstreamConfig{Name: "u", Address: "8.8.8.8:53"}, false},
		{"empty name", config.UpstreamConfig{Name: "", Address: "8.8.8.8:53"}, true},
		{"bad address", config.UpstreamConfig{Name: "u", Address: "8.8.8.8"}, true},
		{"valid doh", config.UpstreamConfig{Name: "u", Address: "", DoHURL: "https://dns.example.com/dns-query"}, false},
		{"http doh rejected", config.UpstreamConfig{Name: "u", DoHURL: "http://dns.example.com/dns-query"}, true},
		{"doh missing host", config.UpstreamConfig{Name: "u", DoHURL: "https:///dns-query"}, true},
		{"bad proxy", config.UpstreamConfig{Name: "u", Address: "8.8.8.8:53", HTTPProxyAddress: "not-a-host"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateUpstreamInput(tt.uc)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateUpstreamInput(%+v) error = %v, wantErr %v", tt.uc, err, tt.wantErr)
			}
		})
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
