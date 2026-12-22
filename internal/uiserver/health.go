package uiserver

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/scan"
	"github.com/karthikmprakash/agents-secret-manager/internal/session"
	"github.com/karthikmprakash/agents-secret-manager/internal/update"
)

type doctorRequest struct {
	History bool `json:"history"`
}

func (s *Server) doctor(w http.ResponseWriter, r *http.Request) {
	var req doctorRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	l, err := manifest.LoadLayers(cwd)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	if len(l.Merged().Secrets) == 0 {
		writeJSON(w, 200, map[string]any{"output": "No registered values to check. Add credentials before scanning.", "exit": 2})
		return
	}
	v, err := session.OpenVault()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	var known []scan.Secret
	var names []string
	for name, sec := range l.Merged().Secrets {
		if !sec.IsSensitive() {
			continue // config values are not leaks
		}
		names = append(names, name)
		ref, _ := manifest.ParseRef(sec.Ref)
		if val, found, _ := v.Get(ref.Path); found {
			known = append(known, scan.Secret{Name: name, Value: val})
		}
	}
	home, _ := os.UserHomeDir()
	result := scan.Run(scan.Options{ProjectDir: session.Dir(l, cwd), HomeDir: home, NoHistory: !req.History, Depth: 500}, known, names)
	var out strings.Builder
	fmt.Fprintf(&out, "%d finding(s) in %d scanned files; %d files skipped.\n", len(result.Findings), result.Scanned, result.Skipped)
	for _, f := range result.Findings {
		fmt.Fprintf(&out, "%s — %s (%s)\n", f.Location, f.Name, f.Kind)
	}
	for _, warning := range result.Warnings {
		fmt.Fprintln(&out, warning)
	}
	fmt.Fprintln(&out, "Only registered exact values and managed assignments are checked. Encoded, rotated or unregistered values may be missed.")
	code := 0
	if len(result.Findings) > 0 {
		code = 1
	} else if len(result.Warnings) > 0 {
		code = 2
	}
	writeJSON(w, 200, map[string]any{"output": out.String(), "exit": code})
}

// checkUpdate is the only endpoint that contacts GitHub. The UI calls it from
// the explicit update button; the dashboard never checks in the background.
func (s *Server) checkUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if err := decode(r, &body); err != nil {
		writeError(w, 400, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	result, err := update.Check(ctx, BuildVersion)
	if err != nil {
		writeError(w, 502, err)
		return
	}
	writeJSON(w, 200, result)
}
