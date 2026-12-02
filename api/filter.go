package api

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/bata94/northstar/hooks"
)

// blockingHook returns the current blocking hook, or nil if blocking is
// disabled. The hook may be swapped on config reload, so it is always
// loaded from the atomic holder.
func (s *Server) blockingHook() *hooks.BlockingHook {
	if s.blocking == nil {
		return nil
	}
	return s.blocking.Load()
}

func (s *Server) handleBlocklists(w http.ResponseWriter, r *http.Request) {
	blocking := s.blockingHook()
	if blocking == nil {
		writeOK(w, []any{})
		return
	}
	paths := blocking.Blocklists()
	result := make([]map[string]any, 0, len(paths))
	for _, p := range paths {
		count := 0
		if f := blocking.Filter(); f != nil {
			count = f.BlocklistLen()
		}
		result = append(result, map[string]any{
			"path":  p,
			"count": count,
		})
	}
	writeOK(w, result)
}

func (s *Server) handleAllowlists(w http.ResponseWriter, r *http.Request) {
	blocking := s.blockingHook()
	if blocking == nil {
		writeOK(w, []any{})
		return
	}
	paths := blocking.Allowlists()
	result := make([]map[string]any, 0, len(paths))
	for _, p := range paths {
		count := 0
		if f := blocking.Filter(); f != nil {
			count = f.AllowlistLen()
		}
		result = append(result, map[string]any{
			"path":  p,
			"count": count,
		})
	}
	writeOK(w, result)
}

func (s *Server) handleFilterReload(w http.ResponseWriter, r *http.Request) {
	blocking := s.blockingHook()
	if blocking == nil {
		writeError(w, http.StatusBadRequest, "blocking hook not enabled")
		return
	}
	if err := blocking.ReloadFilter(); err != nil {
		writeInternalError(w, "filter reload", err)
		return
	}
	slog.Info("Filters reloaded via API")
	writeOK(w, map[string]string{"status": "reloaded"})
}

func (s *Server) handleFilterTest(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if input.Domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}

	blocked := false
	action := ""
	by := ""

	if blocking := s.blockingHook(); blocking != nil {
		if f := blocking.Filter(); f != nil && f.IsBlocked(input.Domain) {
			blocked = true
			action = blocking.BlockAction()
			by = "blocklist"
		}
		if rpz := blocking.RPZ(); rpz != nil {
			if rpzAction, ok := rpz.Match(input.Domain); ok {
				blocked = true
				action = rpzAction
				by = "rpz"
			}
		}
	}

	writeOK(w, map[string]any{
		"domain":  input.Domain,
		"blocked": blocked,
		"action":  action,
		"by":      by,
	})
}

func (s *Server) handleFilterStats(w http.ResponseWriter, r *http.Request) {
	blockListCount := 0
	allowListCount := 0
	rpzCount := 0
	blocklists := []string{}
	allowlists := []string{}
	if blocking := s.blockingHook(); blocking != nil {
		if f := blocking.Filter(); f != nil {
			blockListCount = f.BlocklistLen()
			allowListCount = f.AllowlistLen()
		}
		if rpz := blocking.RPZ(); rpz != nil {
			rpzCount = rpz.Len()
		}
		blocklists = blocking.Blocklists()
		allowlists = blocking.Allowlists()
	}

	writeOK(w, map[string]any{
		"blocklist_entries": blockListCount,
		"allowlist_entries": allowListCount,
		"rpz_zones":         rpzCount,
		"blocklists":        blocklists,
		"allowlists":        allowlists,
	})
}
