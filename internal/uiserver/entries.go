package uiserver

import (
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/karthikmprakash/agents-secret-manager/internal/audit"
	"github.com/karthikmprakash/agents-secret-manager/internal/config"
	"github.com/karthikmprakash/agents-secret-manager/internal/generate"
	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/secrets"
	"github.com/karthikmprakash/agents-secret-manager/internal/session"
)

// maskHint keeps the last four characters of a sensitive value so the owner can
// recognize it without putting the whole value on screen.
func maskHint(value string) string {
	runes := []rune(value)
	if len(runes) < 8 {
		return "••••"
	}
	return "••••" + string(runes[len(runes)-4:])
}

type revealRequest struct {
	Name  string `json:"name"`
	Scope string `json:"scope,omitempty"`
}

// reveal returns one value to the authenticated local UI and records the
// action. It is intentionally not exposed over MCP.
func (s *Server) reveal(w http.ResponseWriter, r *http.Request) {
	var req revealRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	if !manifest.ValidName(req.Name) {
		writeError(w, 400, fmt.Errorf("invalid secret name"))
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	loaded, err := manifest.LoadOptional(cwd)
	if err != nil {
		writeError(w, 500, err)
		return
	}
	merged := loaded.Merged()
	secret, ok := merged.Secrets[req.Name]
	if !ok {
		writeError(w, 404, fmt.Errorf("%s is not declared", req.Name))
		return
	}
	if req.Scope == "global" && loaded.Project != nil {
		if _, projectOwns := loaded.Project.Secrets[req.Name]; projectOwns {
			if global, ok := loaded.Global.Secrets[req.Name]; ok {
				secret = global
			}
		}
	}
	ref, err := manifest.ParseRef(secret.Ref)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	v, err := session.OpenVault()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	value, found, err := v.Get(ref.Path)
	if err != nil {
		writeError(w, 500, err)
		return
	}
	if !found {
		writeError(w, 404, fmt.Errorf("%s has no stored value", req.Name))
		return
	}
	if dir, err := config.Dir(); err == nil {
		_ = audit.Append(dir, audit.Entry{
			TS:      time.Now().UTC().Format(time.RFC3339),
			Session: audit.NewSession(),
			Action:  "reveal",
			Secrets: []string{req.Name},
			Cmd:     "sm ui reveal",
			CWD:     cwd,
		})
	}
	writeJSON(w, 200, map[string]any{
		"name":      req.Name,
		"value":     value,
		"sensitive": secret.IsSensitive(),
	})
}

func (s *Server) initialize(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if err := decode(r, &body); err != nil {
		writeError(w, 400, err)
		return
	}
	if err := secrets.Initialize(); err != nil {
		writeError(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

type addRequest struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Scope     string `json:"scope"`
	Transport string `json:"transport"`
	Generate  string `json:"generate"`
	Service   string `json:"service"`
	Sensitive *bool  `json:"sensitive"`
}

func target(scope string) (string, error) {
	if scope == "" || scope == "global" {
		p, _, err := manifest.EnsureGlobal()
		return p, err
	}
	if scope != "project" {
		return "", fmt.Errorf("scope must be global or project")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	p, ok := manifest.FindProject(cwd)
	if !ok {
		return "", fmt.Errorf("no project manifest; use global or run sm init in a project")
	}
	return p, nil
}
func valueOrGenerate(value, spec string) (string, error) {
	if value != "" && spec != "" {
		return "", fmt.Errorf("choose a value or generation, not both")
	}
	if spec != "" {
		return generate.Value(spec)
	}
	return value, nil
}
func (s *Server) add(w http.ResponseWriter, r *http.Request) {
	var req addRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	if !manifest.ValidName(req.Name) {
		writeError(w, 400, fmt.Errorf("invalid secret name"))
		return
	}
	value, err := valueOrGenerate(req.Value, req.Generate)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	p, err := target(req.Scope)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	if err := secrets.AddBatch(p, []secrets.Input{{Name: req.Name, Value: value, Secret: manifest.Secret{Transport: req.Transport, Generate: req.Generate, Service: req.Service, Sensitive: req.Sensitive}}}, false); err != nil {
		writeError(w, 409, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "name": req.Name})
}

type groupRequest struct {
	Name    string `json:"name"`
	Scope   string `json:"scope"`
	Service string `json:"service"`
}

func (s *Server) service(w http.ResponseWriter, r *http.Request) {
	var req struct {
		From  string   `json:"from"`
		To    string   `json:"to"`
		Scope string   `json:"scope"`
		Names []string `json:"names"`
	}
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	p, err := target(req.Scope)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	names, err := secrets.MoveService(p, req.From, req.To, req.Names)
	if err != nil {
		writeError(w, 409, err)
		return
	}
	writeJSON(w, 200, map[string]any{"names": names})
}

func (s *Server) group(w http.ResponseWriter, r *http.Request) {
	var req groupRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	if !manifest.ValidName(req.Name) {
		writeError(w, 400, fmt.Errorf("invalid secret name"))
		return
	}
	p, err := target(req.Scope)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	if err := secrets.SetService(p, req.Name, req.Service); err != nil {
		writeError(w, 409, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "name": req.Name, "service": req.Service})
}

type rotateRequest struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Generate string `json:"generate"`
}

func (s *Server) rotate(w http.ResponseWriter, r *http.Request) {
	var req rotateRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	value, err := valueOrGenerate(req.Value, req.Generate)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	if err := secrets.Rotate(cwd, req.Name, value); err != nil {
		writeError(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

type entryRequest struct {
	Name    string `json:"name"`
	NewName string `json:"newName,omitempty"`
	Scope   string `json:"scope"`
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request) {
	var req entryRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	p, err := target(req.Scope)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	kept, err := secrets.Remove(p, req.Name)
	if err != nil {
		writeError(w, 409, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "kept": kept})
}

func (s *Server) rename(w http.ResponseWriter, r *http.Request) {
	var req entryRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	p, err := target(req.Scope)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	if err := secrets.Rename(p, req.Name, req.NewName); err != nil {
		writeError(w, 409, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
