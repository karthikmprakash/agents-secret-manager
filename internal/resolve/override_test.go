package resolve

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
)

type overrideStore map[string]string

func (m overrideStore) Get(k string) (string, bool, error) { v, ok := m[k]; return v, ok, nil }

func TestAliasOverrideIsMasked(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("GH_TOKEN=sm://TOKEN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := &manifest.Loaded{Global: &manifest.Manifest{Secrets: map[string]manifest.Secret{"TOKEN": {Ref: "vault://global/TOKEN", Transport: "env"}}}}
	res, err := Build(l, overrideStore{"global/TOKEN": "stored"}, dir, Options{AllowPlaintext: true, Environ: []string{"GH_TOKEN=override"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Redactions["override"] != "TOKEN" {
		t.Fatalf("override not masked: %v", res.Redactions)
	}
}
