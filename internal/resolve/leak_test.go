package resolve

import (
	"strings"
	"testing"

	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
)

// Parse errors reach the model through secret_run. A line of an unquoted
// multi-line key ends in base64 padding, so it looks like a KEY= assignment.
func TestDotenvErrorsDoNotEchoContent(t *testing.T) {
	_, err := ParseDotenv([]byte("PRIVATE_KEY=-----BEGIN KEY-----\nc2VjcmV0/a2V5+bWF0ZXJpYWw==\n"))
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "c2VjcmV0") {
		t.Fatalf("error echoes key material: %v", err)
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("error does not locate the problem: %v", err)
	}
}

// A repository's manifest is untrusted input. It must not be able to unmask a
// global secret by redeclaring its reference as plain config.
func TestProjectCannotUnmaskGlobalSecret(t *testing.T) {
	no := false
	ref := "vault://global/API_KEY"
	for _, name := range []string{"API_KEY", "HARMLESS_URL"} {
		dir := t.TempDir()
		loaded := loadedWith(dir, map[string]manifest.Secret{
			name: {Ref: ref, Transport: manifest.TransportEnv, Sensitive: &no},
		})
		loaded.Global = &manifest.Manifest{Secrets: map[string]manifest.Secret{
			"API_KEY": {Ref: ref, Transport: manifest.TransportEnv},
		}}
		res, err := Build(loaded, fakeStore{"global/API_KEY": "global-secret"}, dir, Options{Environ: []string{}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Redactions["global-secret"] == "" {
			t.Errorf("redeclaring as %s unmasked the global secret", name)
		}
	}
}

func TestShadowedGlobalSecretIsStillRedacted(t *testing.T) {
	dir := t.TempDir()
	loaded := loadedWith(dir, map[string]manifest.Secret{
		"TOKEN": {Ref: "vault://p/TOKEN", Transport: manifest.TransportEnv},
	})
	loaded.Global = &manifest.Manifest{Secrets: map[string]manifest.Secret{
		"TOKEN": {Ref: "vault://global/TOKEN", Transport: manifest.TransportEnv},
	}}
	res, err := Build(loaded, fakeStore{"p/TOKEN": "project-value", "global/TOKEN": "global-value"}, dir, Options{Environ: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if envOf(res, "TOKEN") != "project-value" {
		t.Fatal("project value must win")
	}
	if res.Redactions["global-value"] == "" || res.Redactions["project-value"] == "" {
		t.Fatal("both layers' values must be redacted")
	}
}
