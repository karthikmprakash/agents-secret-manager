// Package session is the single path from a working directory to usable vault
// values: load manifests, check project approval, then unlock the vault.
package session

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/karthikmprakash/agents-secret-manager/internal/keys"
	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/store/vaultfile"
	"github.com/karthikmprakash/agents-secret-manager/internal/trust"
)

// ErrUntrusted means the project's files have not been approved as they are.
var ErrUntrusted = errors.New("project files need approval")

// Project is the set of declarations that apply to a directory.
type Project struct {
	Loaded *manifest.Loaded
	// Dir holds the project manifest and .env files (cwd when global-only).
	Dir string
}

// Load reads the manifests that apply to cwd without touching the vault.
func Load(cwd string) (*Project, error) {
	loaded, err := manifest.LoadLayers(cwd)
	if err != nil {
		return nil, err
	}
	return &Project{Loaded: loaded, Dir: Dir(loaded, cwd)}, nil
}

// Dir returns where the project's .env files live.
func Dir(loaded *manifest.Loaded, cwd string) string {
	if loaded.ProjectPath != "" {
		return filepath.Dir(loaded.ProjectPath)
	}
	return cwd
}

// RequireTrust fails with ErrUntrusted unless the project files are approved.
func (p *Project) RequireTrust() error {
	state, err := trust.Check(p.Dir)
	if err != nil {
		return err
	}
	if !state.OK() {
		return fmt.Errorf("%w (%s): review %s in a terminal with `sm trust`", ErrUntrusted, state, p.Dir)
	}
	return nil
}

// OpenVault unlocks the local vault with the configured identity.
func OpenVault() (*vaultfile.Vault, error) {
	identity, err := keys.Get()
	if err != nil {
		return nil, err
	}
	path, err := keys.VaultPath()
	if err != nil {
		return nil, err
	}
	return vaultfile.Open(path, identity)
}

// Value reads one declared entry.
func Value(v *vaultfile.Vault, s manifest.Secret) (string, bool, error) {
	ref, err := manifest.ParseRef(s.Ref)
	if err != nil {
		return "", false, err
	}
	return v.Get(ref.Path)
}
