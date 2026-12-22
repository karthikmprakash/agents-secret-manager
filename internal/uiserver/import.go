package uiserver

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/karthikmprakash/agents-secret-manager/internal/detect"
	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/resolve"
	"github.com/karthikmprakash/agents-secret-manager/internal/secrets"
	"github.com/karthikmprakash/agents-secret-manager/internal/session"
)

type detectRequest struct {
	Text  string `json:"text"`
	Scope string `json:"scope,omitempty"`
}

type detectView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Value     string `json:"value"`
	Service   string `json:"service,omitempty"`
	Sensitive bool   `json:"sensitive"`
	Source    string `json:"source"`
	Existing  bool   `json:"existing"`
	NewGroup  bool   `json:"newGroup"`
	Line      int    `json:"line"`
	Reason    string `json:"reason"`
	Conflict  string `json:"conflict"`
}

func (s *Server) detect(w http.ResponseWriter, r *http.Request) {
	var req detectRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	if len(req.Text) > 128<<10 {
		writeError(w, 400, fmt.Errorf("paste is too large (128 KiB limit)"))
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
	merged, err := importManifest(loaded, req.Scope)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	groups := map[string]bool{}
	for _, group := range merged.Services() {
		groups[group] = true
	}
	report := detect.Analyze(req.Text)
	suggestions := report.Suggestions
	lookup := importLookup(merged)
	out := make([]detectView, 0, len(suggestions))
	for _, suggestion := range suggestions {
		_, exists := merged.Secrets[suggestion.Name]
		out = append(out, detectView{
			ID:        suggestion.ID,
			Name:      suggestion.Name,
			Value:     suggestion.Value,
			Service:   suggestion.Service,
			Sensitive: suggestion.Sensitive,
			Source:    suggestion.Source,
			Existing:  exists,
			NewGroup:  suggestion.Service != "" && !groups[suggestion.Service],
			Line:      suggestion.Line,
			Reason:    suggestion.Reason,
			Conflict:  lookup(suggestion.Name, suggestion.Value),
		})
	}
	writeJSON(w, 200, map[string]any{"suggestions": out, "warnings": report.Warnings})
}

type detectedEdit struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Value     *string `json:"value,omitempty"`
	Service   *string `json:"service,omitempty"`
	Sensitive *bool   `json:"sensitive,omitempty"`
}

type addDetectedRequest struct {
	Text    string            `json:"text"`
	Names   []string          `json:"names"`
	Renames map[string]string `json:"renames"`
	Scope   string            `json:"scope"`
	Entries []detectedEdit    `json:"entries,omitempty"`
}

// importLookup compares locally without returning stored values to the UI.
func importLookup(m *manifest.Manifest) func(string, string) string {
	v, _ := session.OpenVault()
	return func(name, value string) string {
		sec, exists := m.Secrets[name]
		if !exists {
			return "new"
		}
		if v == nil {
			return "unavailable"
		}
		ref, _ := manifest.ParseRef(sec.Ref)
		stored, found, err := v.Get(ref.Path)
		if err != nil || !found {
			return "unavailable"
		}
		if stored == value {
			return "same"
		}
		return "different"
	}
}

func importManifest(l *manifest.Loaded, scope string) (*manifest.Manifest, error) {
	var m *manifest.Manifest
	switch scope {
	case "", "global":
		m = l.Global
	case "project":
		if l.Project == nil {
			return nil, fmt.Errorf("no project manifest found")
		}
		m = l.Project
	default:
		return nil, fmt.Errorf("scope must be global or project")
	}
	if m == nil {
		m = &manifest.Manifest{Secrets: map[string]manifest.Secret{}}
	}
	return m, nil
}

func prepareDetected(req addDetectedRequest) ([]secrets.Input, error) {
	if len(req.Text) > 128<<10 {
		return nil, fmt.Errorf("paste is too large (128 KiB limit)")
	}
	parsed := detect.Parse(req.Text)
	byID := map[string]detect.Suggestion{}
	byName := map[string]detect.Suggestion{}
	for _, s := range parsed {
		byID[s.ID] = s
		byName[s.Name] = s
	}
	entries := req.Entries
	if len(entries) == 0 {
		for _, name := range req.Names {
			s, ok := byName[name]
			if !ok {
				return nil, fmt.Errorf("selected entry was not detected; parse the text again")
			}
			edited := name
			if renamed, ok := req.Renames[name]; ok {
				edited = renamed
			}
			entries = append(entries, detectedEdit{ID: s.ID, Name: edited})
		}
	}
	if len(entries) == 0 || len(entries) > 50 {
		return nil, fmt.Errorf("select between 1 and 50 entries")
	}
	seenID, seenName := map[string]bool{}, map[string]bool{}
	var inputs []secrets.Input
	for _, edit := range entries {
		s, ok := byID[edit.ID]
		if !ok || seenID[edit.ID] {
			return nil, fmt.Errorf("invalid or repeated entry selection; parse the text again")
		}
		seenID[edit.ID] = true
		name := strings.TrimSpace(edit.Name)
		if !manifest.ValidName(name) || seenName[name] {
			return nil, fmt.Errorf("entry names must be valid and unique")
		}
		seenName[name] = true
		if edit.Value != nil {
			s.Value = *edit.Value
		}
		if edit.Service != nil {
			s.Service = strings.TrimSpace(*edit.Service)
		}
		if s.Service != "" && !manifest.ValidService(s.Service) {
			return nil, fmt.Errorf("group names must use letters, digits, dot, dash or underscore (max 32)")
		}
		if edit.Sensitive != nil {
			s.Sensitive = *edit.Sensitive
		}
		if s.Value == "" || strings.ContainsRune(s.Value, 0) || len(s.Value) > 1<<20 {
			return nil, fmt.Errorf("each value must be non-empty, without NUL bytes, and at most 1 MiB")
		}
		sensitive := s.Sensitive
		inputs = append(inputs, secrets.Input{Name: name, Value: s.Value, Secret: manifest.Secret{Service: s.Service, Sensitive: &sensitive}})
	}
	return inputs, nil
}

func (s *Server) reviewDetected(w http.ResponseWriter, r *http.Request) {
	var req addDetectedRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	inputs, err := prepareDetected(req)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	l, err := manifest.LoadOptional(cwd)
	if err != nil {
		writeError(w, 500, err)
		return
	}
	m, err := importManifest(l, req.Scope)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	lookup := importLookup(m)
	items := []map[string]string{}
	for _, in := range inputs {
		items = append(items, map[string]string{"name": in.Name, "conflict": lookup(in.Name, in.Value)})
	}
	writeJSON(w, 200, map[string]any{"entries": items})
}

func (s *Server) addDetected(w http.ResponseWriter, r *http.Request) {
	var req addDetectedRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	inputs, err := prepareDetected(req)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	p, err := target(req.Scope)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	if err := secrets.AddBatch(p, inputs, true); err != nil {
		writeError(w, 409, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(inputs)})
}

type importRequest struct {
	Data    string   `json:"data"`
	Preview bool     `json:"preview"`
	Names   []string `json:"names"`
}

func (s *Server) bulkImport(w http.ResponseWriter, r *http.Request) {
	var req importRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	vars, err := resolve.ParseDotenv([]byte(req.Data))
	if err != nil {
		writeError(w, 400, fmt.Errorf("invalid dotenv input; use one NAME=value assignment per line"))
		return
	}
	names := resolve.Keys([]byte(req.Data))
	available := []string{}
	for _, name := range names {
		if vars[name] != "" && !strings.HasPrefix(vars[name], "sm://") {
			available = append(available, name)
		}
	}
	if req.Preview {
		writeJSON(w, 200, map[string]any{"names": available})
		return
	}
	if len(req.Names) == 0 {
		writeError(w, 400, fmt.Errorf("select at least one secret"))
		return
	}
	inputs := []secrets.Input{}
	for _, name := range req.Names {
		value, ok := vars[name]
		if !ok {
			writeError(w, 400, fmt.Errorf("selected name not found"))
			return
		}
		inputs = append(inputs, secrets.Input{Name: name, Value: value})
	}
	p, err := target("global")
	if err != nil {
		writeError(w, 500, err)
		return
	}
	if err := secrets.AddBatch(p, inputs, true); err != nil {
		writeError(w, 409, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(inputs)})
}
