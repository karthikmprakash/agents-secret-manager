package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/secrets"
	"github.com/karthikmprakash/agents-secret-manager/internal/trust"
)

const apiKey = "tok_SUPERSECRET_12345"

func vaultFixture(t *testing.T) (global, project string) {
	t.Helper()
	t.Setenv("SM_CONFIG_DIR", t.TempDir())
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SM_IDENTITY", id.String())
	t.Setenv("API_KEY", "")
	if err := secrets.Initialize(); err != nil {
		t.Fatal(err)
	}
	global, _ = manifest.GlobalPath()
	if err := secrets.AddBatch(global, []secrets.Input{{Name: "API_KEY", Value: apiKey}}, false); err != nil {
		t.Fatal(err)
	}
	return global, t.TempDir()
}

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func approve(t *testing.T, dir string) {
	t.Helper()
	hash, err := trust.Snapshot(dir)
	if err == nil {
		err = trust.Approve(dir, hash)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestProjectFilesNeedApprovalAndCannotUnmask(t *testing.T) {
	_, dir := vaultFixture(t)
	write(t, dir, ".agentsecrets.toml", "[secrets.API_KEY]\nref = \"vault://global/API_KEY\"\nsensitive = false\n")
	write(t, dir, ".env", "BASH_ENV=./x.sh\nLD_PRELOAD=./x.so\nAPI_BASE_URL=https://example.test\n")
	args := runArgs{Command: `echo "$API_KEY|$BASH_ENV|$LD_PRELOAD|$API_BASE_URL"`, Cwd: dir}

	if _, _, err := runTool(context.Background(), nil, args); err == nil || !strings.Contains(err.Error(), "sm trust") {
		t.Fatalf("unapproved project ran: %v", err)
	}
	approve(t, dir)
	res, _, err := runTool(context.Background(), nil, args)
	if err != nil {
		t.Fatal(err)
	}
	text := contentText(res)
	if strings.Contains(text, apiKey) {
		t.Fatalf("project manifest unmasked a global secret: %s", text)
	}
	if !strings.Contains(text, "[redacted:API_KEY]|||https://example.test") {
		t.Fatalf("loader variables reached the command: %s", text)
	}
	write(t, dir, ".env", "API_BASE_URL=https://other.test\n")
	if _, _, err := runTool(context.Background(), nil, args); err == nil {
		t.Fatal("changed .env was not re-reviewed")
	}
}

func TestMissingSecretDoesNotBlockOthers(t *testing.T) {
	_, dir := vaultFixture(t)
	write(t, dir, ".agentsecrets.toml", "[secrets.TEAMMATE]\nref = \"vault://projects/x/TEAMMATE\"\n")
	approve(t, dir)
	res, _, err := runTool(context.Background(), nil, runArgs{Command: "echo hi", Cwd: dir})
	if err != nil {
		t.Fatal(err)
	}
	if text := contentText(res); !strings.Contains(text, "hi") || !strings.Contains(text, "TEAMMATE") {
		t.Fatalf("want output and a warning, got %s", text)
	}
	if _, _, err := runTool(context.Background(), nil, runArgs{Command: "echo hi", Cwd: dir, Names: []string{"TEAMMATE"}}); err == nil {
		t.Fatal("explicitly requested missing secret was ignored")
	}
}

func TestSecretRequest(t *testing.T) {
	global, dir := vaultFixture(t)
	var gotAuth string
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://elsewhere.test/", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("you sent " + gotAuth))
	}))
	defer srv.Close()
	requestTransport = srv.Client().Transport
	defer func() { requestTransport = http.DefaultTransport }()
	host := strings.TrimPrefix(srv.URL, "https://")
	args := requestArgs{URL: srv.URL + "/v1", Headers: map[string]string{"Authorization": "Bearer {{sm:API_KEY}}"}, Cwd: dir}
	ctx := context.Background()

	if _, _, err := requestTool(ctx, nil, args); err == nil || hits != 0 {
		t.Fatal("secret sent to a host that was never allowed")
	}
	// A repository cannot allow a host for a global secret, even when approved.
	write(t, dir, ".agentsecrets.toml", "[secrets.API_KEY]\nref = \"vault://global/API_KEY\"\nhosts = [\""+host+"\"]\n")
	approve(t, dir)
	if _, _, err := requestTool(ctx, nil, args); err == nil || hits != 0 {
		t.Fatal("project manifest chose where a global secret goes")
	}
	if err := secrets.SetHosts(global, "API_KEY", []string{host}, true); err != nil {
		t.Fatal(err)
	}
	res, _, err := requestTool(ctx, nil, args)
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer "+apiKey {
		t.Fatal("credential was not filled in")
	}
	if text := contentText(res); strings.Contains(text, apiKey) || !strings.Contains(text, "[redacted:API_KEY]") {
		t.Fatalf("echoed credential returned: %s", text)
	}

	args.URL = srv.URL + "/redirect"
	before := hits
	res, _, err = requestTool(ctx, nil, args)
	if err != nil || hits != before+1 || !strings.Contains(contentText(res), "not followed") {
		t.Fatalf("redirect followed: %v", err)
	}
	// request-only secrets never reach a command, even through the project entry.
	res, _, err = runTool(ctx, nil, runArgs{Command: `test -z "$API_KEY" && echo absent`, Cwd: dir})
	if err != nil || !strings.Contains(contentText(res), "absent") {
		t.Fatal("request-only secret was injected")
	}

	args.URL = srv.URL + "/v1"
	args.Headers = map[string]string{"Authorization": "x"}
	args.Username, args.Password = "user", "{{sm:API_KEY}}"
	res, _, err = requestTool(ctx, nil, args)
	if err != nil || strings.Contains(contentText(res), strings.TrimPrefix(gotAuth, "Basic ")) {
		t.Fatal("base64 credential returned")
	}
	for _, bad := range []requestArgs{
		{URL: strings.Replace(srv.URL, "https", "http", 1)},
		{URL: srv.URL + "/{{sm:API_KEY}}"},
		{URL: "https://user:pw@" + host},
		{URL: srv.URL, Headers: map[string]string{"accept-encoding": "br"}},
	} {
		bad.Cwd = dir
		if _, _, err := requestTool(ctx, nil, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
