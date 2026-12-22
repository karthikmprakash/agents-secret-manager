package uiserver

import (
	"errors"
	"net/http"
	"os"
	"sort"

	"github.com/karthikmprakash/agents-secret-manager/internal/audit"
	"github.com/karthikmprakash/agents-secret-manager/internal/config"
	"github.com/karthikmprakash/agents-secret-manager/internal/keys"
	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/session"
	"github.com/karthikmprakash/agents-secret-manager/internal/store/vaultfile"
	"github.com/karthikmprakash/agents-secret-manager/internal/update"
)

type secretView struct {
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	Transport string `json:"transport"`
	Ref       string `json:"ref"`
	Status    string `json:"status"`
	Service   string `json:"service,omitempty"`
	Sensitive bool   `json:"sensitive"`
	// Preview is the full value for plain config entries, or a last-four hint
	// for sensitive values. The full sensitive value is only returned by
	// /api/reveal after an explicit local action.
	Preview    string `json:"preview,omitempty"`
	Revealable bool   `json:"revealable,omitempty"`
}
type auditView struct {
	TS      string   `json:"ts"`
	Action  string   `json:"action"`
	Secrets []string `json:"secrets"`
	Cmd     string   `json:"cmd"`
}
type stateResponse struct {
	Vault           string         `json:"vault"`
	GlobalManifest  string         `json:"globalManifest"`
	ProjectManifest string         `json:"projectManifest"`
	ProjectName     string         `json:"projectName"`
	Initialized     bool           `json:"initialized"`
	VaultError      string         `json:"vaultError,omitempty"`
	AuditError      string         `json:"auditError,omitempty"`
	Secrets         []secretView   `json:"secrets"`
	Audit           []auditView    `json:"audit"`
	Update          *update.Result `json:"update,omitempty"`
}

func (s *Server) state(w http.ResponseWriter, r *http.Request) {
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
	resp := stateResponse{GlobalManifest: l.GlobalPath, ProjectManifest: l.ProjectPath, ProjectName: l.Merged().Project.Name, Secrets: []secretView{}, Audit: []auditView{}}
	vp, err := keys.VaultPath()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	resp.Vault = vp
	var v *vaultfile.Vault
	if v, err = session.OpenVault(); err == nil {
		_, err = os.Stat(vp)
		resp.Initialized = err == nil
	}
	if err != nil && !errors.Is(err, keys.ErrNotFound) && !os.IsNotExist(err) {
		resp.VaultError = "Vault unavailable. Unlock your Keychain or restore the correct identity and vault."
	}
	if errors.Is(err, keys.ErrNotFound) {
		if _, e := os.Stat(vp); e == nil {
			resp.VaultError = "Vault exists but its Keychain identity is missing. Restore it before continuing."
		}
	}
	for name, sec := range l.Merged().Secrets {
		scope := "global"
		if l.Project != nil {
			if _, ok := l.Project.Secrets[name]; ok {
				scope = "project"
			}
		}
		status := "unavailable"
		preview := ""
		revealable := false
		if v != nil {
			ref, _ := manifest.ParseRef(sec.Ref)
			stored, found, _ := v.Get(ref.Path)
			status = "missing"
			if found {
				status = "present"
				if sec.IsSensitive() {
					preview = maskHint(stored)
					revealable = true
				} else {
					preview = stored
				}
			}
		}
		resp.Secrets = append(resp.Secrets, secretView{
			Name: name, Scope: scope, Transport: sec.Transport, Ref: sec.Ref,
			Status: status, Service: sec.Service, Sensitive: sec.IsSensitive(),
			Preview: preview, Revealable: revealable,
		})
	}
	sort.Slice(resp.Secrets, func(i, j int) bool { return resp.Secrets[i].Name < resp.Secrets[j].Name })
	dir, err := config.Dir()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	entries, err := audit.Read(dir)
	if err != nil {
		resp.AuditError = "Audit log could not be read; run sm log verify."
	} else {
		for i := len(entries) - 1; i >= 0 && len(resp.Audit) < 50; i-- {
			e := entries[i]
			resp.Audit = append(resp.Audit, auditView{e.TS, e.Action, e.Secrets, e.Cmd})
		}
	}
	if cached, ok := update.Cached(BuildVersion); ok {
		resp.Update = &cached
	}
	writeJSON(w, 200, resp)
}
