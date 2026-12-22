package uiserver

import (
	"fmt"
	"net/http"
	"os"

	"github.com/karthikmprakash/agents-secret-manager/internal/wireup"
)

type agentView struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Status string `json:"status"`
}

func (s *Server) agents(w http.ResponseWriter, r *http.Request) {
	exe, err := os.Executable()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	out := []agentView{}
	for _, t := range wireup.Detect(exe, home) {
		out = append(out, agentView{t.Name, t.Detail, t.Status()})
	}
	writeJSON(w, 200, map[string]any{"agents": out})
}

func (s *Server) mcpConfig(w http.ResponseWriter, r *http.Request) {
	exe, err := os.Executable()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"snippets": wireup.Snippets(exe)})
}

type setupRequest struct {
	Only   string `json:"only"`
	Remove bool   `json:"remove"`
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	var req setupRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	results := []map[string]any{}
	for _, t := range wireup.Detect(exe, home) {
		if req.Only != "" && req.Only != t.Name {
			continue
		}
		var status string
		var err error
		if req.Remove {
			status, err = t.Remove()
		} else {
			status, err = t.Apply()
		}
		item := map[string]any{"name": t.Name, "status": status, "removed": req.Remove}
		if err != nil {
			if req.Remove {
				item["status"] = "Could not remove the sm entry; inspect the harness configuration."
			} else {
				item["status"] = "Configuration failed; existing configuration was preserved. Use sm setup for diagnostics."
			}
			item["failed"] = true
		}
		results = append(results, item)
	}
	if req.Only != "" && len(results) == 0 {
		writeError(w, 404, fmt.Errorf("harness not detected"))
		return
	}
	writeJSON(w, 200, map[string]any{"results": results})
}
