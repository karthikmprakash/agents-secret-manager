// Package mcpserver exposes the vault over the Model Context Protocol (stdio).
//
// Tools: secret_list, secret_run and secret_request. There is deliberately no secret_get:
// values go to child processes or allowed hosts and are never returned to the
// model.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikmprakash/agents-secret-manager/internal/audit"
	"github.com/karthikmprakash/agents-secret-manager/internal/config"
	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/redact"
	"github.com/karthikmprakash/agents-secret-manager/internal/request"
	"github.com/karthikmprakash/agents-secret-manager/internal/resolve"
	"github.com/karthikmprakash/agents-secret-manager/internal/runner"
	"github.com/karthikmprakash/agents-secret-manager/internal/session"
	"github.com/karthikmprakash/agents-secret-manager/internal/trust"
)

const instructions = `You are connected to the user's local secrets vault (sm).

Rules:
- When a command needs credentials (aws, modal, gh, kubectl, database clients, package publishing), call secret_run with the full shell command instead of asking the user for keys or reading .env files.
- For a plain HTTPS API call, prefer secret_request when secret_list shows the API's host for that secret: the credential then never reaches a command.
- If a tool reports that a project is not approved, ask the user to run sm trust in that directory. Do not try to approve it yourself or work around it.
- Call secret_list to see which secret names exist and whether they are present in the vault.
- Credentials are injected into the child process. Known exact values in output are redacted as [redacted:NAME]. This is not a sandbox; do not run untrusted code or attempt to reveal or encode credentials.
- Use names to request only the secrets needed for a command, or service to request a whole group (e.g. service: "stripe"). Omit both only when the required names are not known. Entries marked sensitive=false are plain config (base URLs, model names): injected like the rest, but not masked and not secrets.
- Never ask the user to paste secrets into the chat and never write secrets into files. If a credential is missing, say which name is missing and ask the user to add it (secret_list shows names).
- Set the cwd argument to the project directory when the command should run in a specific project.`

type listArgs struct {
	Cwd string `json:"cwd,omitempty" jsonschema:"optional project directory; defaults to the agent's working directory"`
}

type runArgs struct {
	Command        string   `json:"command" jsonschema:"shell command to run with the project's secrets injected as environment variables, e.g. \"aws s3 ls\""`
	Cwd            string   `json:"cwd,omitempty" jsonschema:"optional project directory; defaults to the agent's working directory"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty" jsonschema:"execution timeout in seconds (default 120, maximum 600)"`
	Names          []string `json:"names,omitempty" jsonschema:"optional secret names needed for this command; omit to use all env secrets"`
	Service        string   `json:"service,omitempty" jsonschema:"optional service name; injects every member declared with that service (e.g. \"stripe\") in addition to names"`
}

// Run serves MCP over stdio until the client disconnects.
func Run(ctx context.Context, version string) error {
	server := newServer(version)
	return server.Run(ctx, &mcp.StdioTransport{})
}

func newServer(version string) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:        "sm",
		Title:       "Agent Secrets Manager",
		Description: "Run commands with vault-injected credentials and exact-value output redaction.",
		Version:     version,
	}, &mcp.ServerOptions{Instructions: instructions})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "secret_list",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		Title:       "List secrets",
		Description: "List secret names declared for the current project (plus global secrets), " +
			"with transport and vault status. Never returns values.",
	}, listTool)

	mcp.AddTool(server, &mcp.Tool{
		Name:  "secret_run",
		Title: "Run with secrets",
		Description: "Run a shell command with the project's secrets injected as environment variables. " +
			"Known exact secret values in output are redacted as [redacted:NAME]. Runs arbitrary shell commands, not a sandbox. " +
			"Use for aws, modal, gh, kubectl, database clients and any command that needs credentials. " +
			"Never ask the user for secrets.",
	}, runTool)

	mcp.AddTool(server, &mcp.Tool{
		Name:  "secret_request",
		Title: "HTTPS request with secrets",
		Description: "Send one HTTPS request with credentials filled in by sm. Write {{sm:NAME}} in a header, the body or basic auth. " +
			"The credential is never exposed to a command, and is only sent to hosts the user allowed for it (see hosts in secret_list). " +
			"Prefer this over secret_run with curl when the secret lists the host. Redirects are not followed.",
	}, requestTool)

	return server
}

func listTool(ctx context.Context, req *mcp.CallToolRequest, args listArgs) (*mcp.CallToolResult, any, error) {
	project, _, err := openProject(args.Cwd)
	if err != nil {
		return nil, nil, err
	}
	merged := project.Loaded.Merged()

	status := map[string]string{}
	if v, err := session.OpenVault(); err == nil {
		for name, s := range merged.Secrets {
			if _, found, err := session.Value(v, s); err != nil {
				status[name] = "invalid ref"
			} else if found {
				status[name] = "present"
			} else {
				status[name] = "missing"
			}
		}
	}

	type item struct {
		Name      string `json:"name"`
		Service   string `json:"service,omitempty"`
		Transport string `json:"transport"`
		Sensitive bool   `json:"sensitive"`
		Status    string `json:"status"`
		// Hosts secret_request may send the value to.
		Hosts []string `json:"hosts,omitempty"`
	}
	items := make([]item, 0, len(merged.Secrets))
	for name, s := range merged.Secrets {
		st := status[name]
		if st == "" {
			st = "unknown (vault unavailable)"
		}
		items = append(items, item{Name: name, Service: s.Service, Transport: s.Transport, Sensitive: s.IsSensitive(), Status: st, Hosts: s.Hosts})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })

	manifestPath := project.Loaded.ProjectPath
	if manifestPath == "" {
		manifestPath = "(global only)"
	}
	payload := map[string]any{
		"manifest": manifestPath,
		"secrets":  items,
	}
	if state, err := trust.Check(project.Dir); err != nil || !state.OK() {
		payload["approval"] = "project files are not approved; ask the user to run `sm trust` in " + project.Dir
	}
	out, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return textResult(string(out)), nil, nil
}

func runTool(ctx context.Context, req *mcp.CallToolRequest, args runArgs) (*mcp.CallToolResult, any, error) {
	if strings.TrimSpace(args.Command) == "" {
		return nil, nil, fmt.Errorf("command is required")
	}
	project, cwd, err := openProject(args.Cwd)
	if err != nil {
		return nil, nil, err
	}
	if err := project.RequireTrust(); err != nil {
		return nil, nil, err
	}
	loaded := project.Loaded
	v, err := session.OpenVault()
	if err != nil {
		return nil, nil, err
	}
	selected := append([]string(nil), args.Names...)
	if args.Service != "" {
		members := loaded.Merged().ServiceMembers(args.Service)
		if len(members) == 0 {
			return nil, nil, fmt.Errorf("no secrets are declared with service %q (secret_list shows services)", args.Service)
		}
		selected = append(selected, members...)
	}
	res, err := resolve.Build(loaded, v, project.Dir, resolve.Options{
		AllowPlaintext: os.Getenv("SM_ALLOW_PLAINTEXT") == "1",
		Names:          selected,
	})
	if err != nil {
		return nil, nil, err
	}

	labels := res.Redactions
	timeout := args.TimeoutSeconds
	if timeout == 0 {
		timeout = 120
	}
	if timeout < 1 || timeout > 600 {
		return nil, nil, fmt.Errorf("timeout_seconds must be between 1 and 600")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	auditDir, err := config.Dir()
	if err != nil {
		return nil, nil, err
	}
	entry := audit.Entry{
		TS:      time.Now().UTC().Format(time.RFC3339),
		Session: audit.NewSession(),
		Cmd:     redact.String(args.Command, labels),
		Secrets: res.Secrets,
		Action:  "inject",
		CWD:     cwd,
	}
	if err := audit.Append(auditDir, entry); err != nil {
		return nil, nil, fmt.Errorf("append audit log: %w", err)
	}

	start := time.Now()
	cmd := runner.Shell(ctx, args.Command)
	cmd.Dir = cwd
	cmd.Env = res.Env
	output := &boundedOutput{limit: 100_000}
	filter := redact.New(output, labels)
	cmd.Stdout, cmd.Stderr = filter, filter
	runErr := cmd.Run()
	if err := filter.Flush(); err != nil && runErr == nil {
		runErr = err
	}
	elapsed := time.Since(start)

	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
			if code < 0 {
				code = 1
			}
		} else {
			return nil, nil, fmt.Errorf("command could not complete")
		}
	}

	text := output.text.String()
	if ctx.Err() != nil {
		text += "\nCommand cancelled or timed out."
		code = 124
	}
	if text == "" {
		text = "(no output)"
	}
	if output.truncated {
		text += "\n… output truncated"
	}
	for _, w := range res.Warnings {
		text = "sm: " + redact.String(w, labels) + "\n" + text
	}
	result := &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: fmt.Sprintf("exit %d · %s\n%s", code, elapsed.Round(time.Millisecond), text)},
		},
		IsError: code != 0,
	}
	return result, nil, nil
}

type boundedOutput struct {
	text      strings.Builder
	limit     int
	truncated bool
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := w.limit - w.text.Len()
	if len(p) > remaining {
		p = p[:remaining]
		w.truncated = true
	}
	_, _ = w.text.Write(p)
	return n, nil
}

type requestArgs struct {
	URL            string            `json:"url" jsonschema:"https URL; placeholders are not allowed here"`
	Method         string            `json:"method,omitempty" jsonschema:"HTTP method (default GET)"`
	Headers        map[string]string `json:"headers,omitempty" jsonschema:"request headers; values may contain {{sm:NAME}}, e.g. {\"Authorization\": \"Bearer {{sm:OPENAI_API_KEY}}\"}"`
	Body           string            `json:"body,omitempty" jsonschema:"request body; may contain {{sm:NAME}}"`
	Username       string            `json:"username,omitempty" jsonschema:"HTTP basic auth user; may contain {{sm:NAME}}"`
	Password       string            `json:"password,omitempty" jsonschema:"HTTP basic auth password; may contain {{sm:NAME}}"`
	Cwd            string            `json:"cwd,omitempty" jsonschema:"optional project directory; defaults to the agent's working directory"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty" jsonschema:"timeout in seconds (default 60, maximum 600)"`
}

// requestTransport is replaced in tests.
var requestTransport http.RoundTripper = http.DefaultTransport

func requestTool(ctx context.Context, req *mcp.CallToolRequest, args requestArgs) (*mcp.CallToolResult, any, error) {
	timeout := args.TimeoutSeconds
	if timeout == 0 {
		timeout = 60
	}
	if timeout < 1 || timeout > 600 {
		return nil, nil, fmt.Errorf("timeout_seconds must be between 1 and 600")
	}
	project, cwd, err := openProject(args.Cwd)
	if err != nil {
		return nil, nil, err
	}
	if err := project.RequireTrust(); err != nil {
		return nil, nil, err
	}
	v, err := session.OpenVault()
	if err != nil {
		return nil, nil, err
	}
	merged := project.Loaded.Merged()
	lookup := func(s manifest.Secret) (string, bool, error) { return session.Value(v, s) }
	redactions := map[string]string{}
	for name, s := range merged.Secrets {
		if value, found, err := lookup(s); err == nil && found && value != "" && s.IsSensitive() {
			redactions[value] = name
		}
	}
	prepared, err := request.Prepare(request.Spec{
		Method: args.Method, URL: args.URL, Headers: args.Headers, Body: args.Body,
		Username: args.Username, Password: args.Password,
	}, merged, lookup, redactions)
	if err != nil {
		return nil, nil, err
	}

	auditDir, err := config.Dir()
	if err != nil {
		return nil, nil, err
	}
	if err := audit.Append(auditDir, audit.Entry{
		TS: time.Now().UTC().Format(time.RFC3339), Session: audit.NewSession(), Action: "request",
		Cmd: prepared.Target, Secrets: prepared.Secrets, CWD: cwd,
	}); err != nil {
		return nil, nil, fmt.Errorf("append audit log: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	resp, err := prepared.Do(ctx, requestTransport, 100_000)
	if err != nil {
		return nil, nil, err
	}
	text := fmt.Sprintf("HTTP %d", resp.Status)
	if resp.ContentType != "" {
		text += " · " + resp.ContentType
	}
	if resp.Location != "" {
		text += "\nredirect not followed: " + resp.Location
	}
	text += "\n" + resp.Body
	if resp.Truncated {
		text += "\n… output truncated"
	}
	result := textResult(text)
	result.IsError = resp.Status >= 400
	return result, nil, nil
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

// openProject resolves cwd and loads its declarations, with a setup hint when
// there are none.
func openProject(dir string) (*session.Project, string, error) {
	cwd, err := resolveCwd(dir)
	if err != nil {
		return nil, "", err
	}
	project, err := session.Load(cwd)
	if err != nil {
		return nil, "", fmt.Errorf("%w — add global secrets with `sm add --global NAME`, or run `sm init` in a project", err)
	}
	return project, cwd, nil
}

func resolveCwd(arg string) (string, error) {
	if arg == "" {
		return os.Getwd()
	}
	abs, err := filepath.Abs(arg)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory", abs)
	}
	return abs, nil
}
