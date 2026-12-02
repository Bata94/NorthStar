package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/bata94/northstar/config"
)

// maxAPIRequestBody bounds request bodies for API endpoints that accept JSON.
const maxAPIRequestBody = 1 << 20 // 1 MiB

// decodeJSONBody decodes a size-limited JSON request body into v.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return nil
}

// validateUpstreamInput rejects upstream definitions that would let an API
// caller redirect the resolver at arbitrary internal endpoints (SSRF) or
// produce a broken configuration.
func validateUpstreamInput(uc config.UpstreamConfig) error {
	if uc.Name == "" {
		return fmt.Errorf("name is required")
	}
	if uc.Address != "" {
		if _, _, err := net.SplitHostPort(uc.Address); err != nil {
			return fmt.Errorf("invalid address %q: %w", uc.Address, err)
		}
	}
	if uc.DoHURL != "" {
		u, err := url.Parse(uc.DoHURL)
		if err != nil {
			return fmt.Errorf("invalid doh_url %q: %w", uc.DoHURL, err)
		}
		if u.Host == "" {
			return fmt.Errorf("invalid doh_url %q: missing host", uc.DoHURL)
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return fmt.Errorf("doh_url must use https://, got %q", uc.DoHURL)
		}
	}
	if uc.HTTPProxyAddress != "" {
		if _, _, err := net.SplitHostPort(uc.HTTPProxyAddress); err != nil {
			return fmt.Errorf("invalid http_proxy_address %q: %w", uc.HTTPProxyAddress, err)
		}
	}
	return nil
}

type upstreamInput struct {
	Name                string   `json:"name"`
	Address             string   `json:"address"`
	Priority            *int     `json:"priority"`
	Timeout             *int     `json:"timeout"`
	TCPOnly             *bool    `json:"tcp_only"`
	TLS                 *bool    `json:"tls"`
	TLSServer           *string  `json:"tls_server_name"`
	DoHURL              *string  `json:"doh_url"`
	DoQ                 *bool    `json:"doq"`
	HTTPProxyAddress    *string  `json:"http_proxy_address"`
	HTTPProxyAuth       *string  `json:"http_proxy_auth,omitempty"`
	HTTP2Enabled        *bool    `json:"http2_enabled"`
	MaxIdleConnsPerHost *int     `json:"max_idle_conns_per_host"`
	HealthChk           *bool    `json:"health_check"`
	HealthInt           *int     `json:"health_interval"`
	HealthTO            *int     `json:"health_timeout"`
	MaxFails            *int     `json:"max_fails"`
	Weight              *int     `json:"weight"`
	AdaptiveTF          *float64 `json:"adaptive_timeout_factor"`
}

func (s *Server) handleUpstreamList(w http.ResponseWriter, r *http.Request) {
	upstreams := s.upstream.Upstreams()
	result := make([]map[string]any, 0, len(upstreams))
	for _, u := range upstreams {
		result = append(result, map[string]any{
			"name":     u.Name,
			"address":  u.Config.Address,
			"priority": u.Config.Priority,
			"healthy":  u.IsHealthy(),
			"latency":  u.EWMA().Milliseconds(),
			"fails":    u.FailCount(),
			"timeout":  u.Config.Timeout,
		})
	}
	writeOK(w, result)
}

func (s *Server) handleUpstreamGet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	upstreams := s.upstream.Upstreams()
	for _, u := range upstreams {
		if u.Name == name {
			http2Enabled := true
			if u.Config.HTTP2Enabled != nil {
				http2Enabled = *u.Config.HTTP2Enabled
			}
			writeOK(w, map[string]any{
				"name":                    u.Name,
				"address":                 u.Config.Address,
				"priority":                u.Config.Priority,
				"timeout":                 u.Config.Timeout,
				"tcp_only":                u.Config.TCPOnly,
				"tls":                     u.Config.TLS,
				"tls_server_name":         u.Config.TLSServerName,
				"doh_url":                 u.Config.DoHURL,
				"doq":                     u.Config.DoQ,
				"http_proxy_address":      u.Config.HTTPProxyAddress,
				"http2_enabled":           http2Enabled,
				"max_idle_conns_per_host": u.Config.MaxIdleConnsPerHost,
				"health_check":            u.Config.HealthCheck,
				"health_interval":         u.Config.HealthInterval,
				"health_timeout":          u.Config.HealthTimeout,
				"max_fails":               u.Config.MaxFails,
				"weight":                  u.Config.Weight,
				"adaptive_timeout_factor": u.Config.AdaptiveTimeoutFactor,
				"healthy":                 u.IsHealthy(),
				"latency_ms":              u.EWMA().Milliseconds(),
				"fail_count":              u.FailCount(),
			})
			return
		}
	}
	writeError(w, http.StatusNotFound, fmt.Sprintf("upstream %q not found", name))
}

func (s *Server) handleUpstreamCreate(w http.ResponseWriter, r *http.Request) {
	var input upstreamInput
	if err := decodeJSONBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if input.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if input.Address == "" {
		writeError(w, http.StatusBadRequest, "address is required")
		return
	}

	for _, u := range s.cfg.Upstreams {
		if u.Name == input.Name {
			writeError(w, http.StatusConflict, fmt.Sprintf("upstream %q already exists", input.Name))
			return
		}
	}

	uc := config.UpstreamConfig{
		Name:    input.Name,
		Address: input.Address,
	}
	if input.Priority != nil {
		uc.Priority = *input.Priority
	}
	if input.Timeout != nil {
		uc.Timeout = *input.Timeout
	}
	if input.TCPOnly != nil {
		uc.TCPOnly = *input.TCPOnly
	}
	if input.TLS != nil {
		uc.TLS = *input.TLS
	}
	if input.TLSServer != nil {
		uc.TLSServerName = *input.TLSServer
	}
	if input.DoHURL != nil {
		uc.DoHURL = *input.DoHURL
	}
	if input.DoQ != nil {
		uc.DoQ = *input.DoQ
	}
	if input.HTTPProxyAddress != nil {
		uc.HTTPProxyAddress = *input.HTTPProxyAddress
	}
	if input.HTTPProxyAuth != nil {
		uc.HTTPProxyAuth = *input.HTTPProxyAuth
	}
	if input.HTTP2Enabled != nil {
		uc.HTTP2Enabled = input.HTTP2Enabled
	}
	if input.MaxIdleConnsPerHost != nil {
		uc.MaxIdleConnsPerHost = *input.MaxIdleConnsPerHost
	}
	if input.HealthChk != nil {
		uc.HealthCheck = *input.HealthChk
	}
	if input.HealthInt != nil {
		uc.HealthInterval = *input.HealthInt
	}
	if input.HealthTO != nil {
		uc.HealthTimeout = *input.HealthTO
	}
	if input.MaxFails != nil {
		uc.MaxFails = *input.MaxFails
	}
	if input.Weight != nil {
		uc.Weight = *input.Weight
	}
	if input.AdaptiveTF != nil {
		uc.AdaptiveTimeoutFactor = *input.AdaptiveTF
	}

	s.cfg.Upstreams = append(s.cfg.Upstreams, uc)
	if err := validateUpstreamInput(uc); err != nil {
		s.cfg.Upstreams = s.cfg.Upstreams[:len(s.cfg.Upstreams)-1]
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.persistConfig(); err != nil {
		writeInternalError(w, "failed to persist config", err)
		return
	}
	if err := s.upstream.ReloadConfig(s.cfg); err != nil {
		writeInternalError(w, "failed to reload upstreams", err)
		return
	}
	// Restart health checks: ReloadConfig may have replaced upstream
	// objects, and the previous checkers probe the now-closed ones.
	s.upstream.StartHealthChecks(context.Background(), s.metrics)
	writeOK(w, map[string]string{"name": input.Name})
}

func (s *Server) handleUpstreamUpdate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var input upstreamInput
	if err := decodeJSONBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	idx := -1
	for i, u := range s.cfg.Upstreams {
		if u.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeError(w, http.StatusNotFound, fmt.Sprintf("upstream %q not found", name))
		return
	}

	uc := &s.cfg.Upstreams[idx]
	if input.Name != "" {
		uc.Name = input.Name
	}
	if input.Address != "" {
		uc.Address = input.Address
	}
	if input.Priority != nil {
		uc.Priority = *input.Priority
	}
	if input.Timeout != nil {
		uc.Timeout = *input.Timeout
	}
	if input.TCPOnly != nil {
		uc.TCPOnly = *input.TCPOnly
	}
	if input.TLS != nil {
		uc.TLS = *input.TLS
	}
	if input.TLSServer != nil {
		uc.TLSServerName = *input.TLSServer
	}
	if input.DoHURL != nil {
		uc.DoHURL = *input.DoHURL
	}
	if input.DoQ != nil {
		uc.DoQ = *input.DoQ
	}
	if input.HTTPProxyAddress != nil {
		uc.HTTPProxyAddress = *input.HTTPProxyAddress
	}
	if input.HTTPProxyAuth != nil {
		uc.HTTPProxyAuth = *input.HTTPProxyAuth
	}
	if input.HTTP2Enabled != nil {
		uc.HTTP2Enabled = input.HTTP2Enabled
	}
	if input.MaxIdleConnsPerHost != nil {
		uc.MaxIdleConnsPerHost = *input.MaxIdleConnsPerHost
	}
	if input.HealthChk != nil {
		uc.HealthCheck = *input.HealthChk
	}
	if input.HealthInt != nil {
		uc.HealthInterval = *input.HealthInt
	}
	if input.HealthTO != nil {
		uc.HealthTimeout = *input.HealthTO
	}
	if input.MaxFails != nil {
		uc.MaxFails = *input.MaxFails
	}
	if input.Weight != nil {
		uc.Weight = *input.Weight
	}
	if input.AdaptiveTF != nil {
		uc.AdaptiveTimeoutFactor = *input.AdaptiveTF
	}

	if err := validateUpstreamInput(*uc); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.persistConfig(); err != nil {
		writeInternalError(w, "failed to persist config", err)
		return
	}
	if err := s.upstream.ReloadConfig(s.cfg); err != nil {
		writeInternalError(w, "failed to reload upstreams", err)
		return
	}
	s.upstream.StartHealthChecks(context.Background(), s.metrics)
	writeOK(w, map[string]string{"name": uc.Name})
}

func (s *Server) handleUpstreamDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	idx := -1
	for i, u := range s.cfg.Upstreams {
		if u.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeError(w, http.StatusNotFound, fmt.Sprintf("upstream %q not found", name))
		return
	}

	s.cfg.Upstreams = append(s.cfg.Upstreams[:idx], s.cfg.Upstreams[idx+1:]...)
	if err := s.persistConfig(); err != nil {
		writeInternalError(w, "failed to persist config", err)
		return
	}
	if err := s.upstream.ReloadConfig(s.cfg); err != nil {
		writeInternalError(w, "failed to reload upstreams", err)
		return
	}
	s.upstream.StartHealthChecks(context.Background(), s.metrics)
	writeOK(w, map[string]string{"deleted": name})
}

func (s *Server) persistConfig() error {
	path := s.cfgPath
	if path == "" {
		path = "./northstar.yaml"
	}
	return config.WriteEffectiveConfig(path, s.cfg)
}
