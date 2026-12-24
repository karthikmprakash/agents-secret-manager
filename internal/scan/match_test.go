package scan

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The third line starts with "++" on purpose: base64 may, and in a diff the
// added line then looks like a "+++" file header.
const pemLike = "-----BEGIN TEST KEY-----\nAAAAfirstline/of+body\n++BBBsecondline/of+body\nCCCC==\n-----END TEST KEY-----\n"

func valueFindings(t *testing.T, res *Result) []string {
	t.Helper()
	var out []string
	for _, f := range res.Findings {
		if f.Kind != "value" {
			continue
		}
		if strings.Contains(f.Snippet, "body") {
			t.Fatalf("snippet leaks the value: %q", f.Snippet)
		}
		out = append(out, f.Location)
	}
	return out
}

func TestMultilineValueForms(t *testing.T) {
	body := strings.TrimSuffix(pemLike, "\n")
	once, _ := json.Marshal(map[string]string{"text": "key: " + pemLike})
	twice, _ := json.Marshal(map[string]string{"text": string(once)})
	lines := strings.Split(body, "\n")
	tests := map[string]struct {
		content string
		want    string // expected "file:line", empty for no finding
	}{
		"raw":                 {"# x\n" + pemLike, "2"},
		"no final newline":    {body, "1"},
		"quoted assignment":   {"A=1\nKEY=\"" + body + "\"\nB=2\n", "2"},
		"crlf":                {strings.ReplaceAll(pemLike, "\n", "\r\n"), "1"},
		"indented yaml":       {"key: |\n  " + strings.ReplaceAll(body, "\n", "\n  ") + "\n", "2"},
		"escaped assignment":  {"A=1\nKEY=\"" + strings.ReplaceAll(body, "\n", `\n`) + "\"\n", "2"},
		"json transcript":     {"{}\n" + string(once) + "\n", "2"},
		"nested json":         {string(twice) + "\n", "1"},
		"restarted first":     {lines[0] + "\n" + pemLike, "2"},
		"different body":      {strings.Replace(pemLike, "CCCC", "DDDD", 1), ""},
		"only shared markers": {lines[0] + "\n" + lines[4] + "\n", ""},
		"interrupted":         {lines[0] + "\n" + lines[1] + "\nother\n" + strings.Join(lines[2:], "\n"), ""},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			proj := t.TempDir()
			path := filepath.Join(proj, ".env")
			write(t, path, test.content)
			got := valueFindings(t, Run(Options{ProjectDir: proj, NoHistory: true}, []Secret{{Value: pemLike, Name: "KEY"}}, nil))
			want := ""
			if test.want != "" {
				want = path + ":" + test.want
			}
			if strings.Join(got, ",") != want {
				t.Fatalf("findings = %v, want %q", got, want)
			}
		})
	}
}

func TestJSONCredentialInsideTranscript(t *testing.T) {
	credential := "{\n  \"type\": \"service\",\n  \"private_key\": \"line1\\nline2\"\n}"
	transcript, _ := json.Marshal(map[string]string{"text": credential})
	proj := t.TempDir()
	write(t, filepath.Join(proj, ".env"), string(transcript)+"\n")
	if got := valueFindings(t, Run(Options{ProjectDir: proj, NoHistory: true}, []Secret{{Value: credential, Name: "CRED"}}, nil)); len(got) != 1 {
		t.Fatalf("findings = %v", got)
	}
}

func TestPartialMatchDoesNotCrossFiles(t *testing.T) {
	proj := t.TempDir()
	lines := strings.SplitAfterN(pemLike, "\n", 3)
	write(t, filepath.Join(proj, ".env"), lines[0]+lines[1])
	write(t, filepath.Join(proj, ".env.local"), lines[2])
	if got := valueFindings(t, Run(Options{ProjectDir: proj, NoHistory: true}, []Secret{{Value: pemLike, Name: "KEY"}}, nil)); len(got) != 0 {
		t.Fatalf("findings = %v", got)
	}
}

func TestMultilineValueInGitHistory(t *testing.T) {
	proj := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		base := []string{"-C", proj, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}
		if out, err := exec.Command("git", append(base, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	write(t, filepath.Join(proj, "id.pem"), "# note\n"+pemLike)
	git("add", ".")
	git("commit", "-qm", "add")
	write(t, filepath.Join(proj, "id.pem"), "removed\n")
	git("commit", "-qam", "remove")

	got := valueFindings(t, Run(Options{ProjectDir: proj}, []Secret{{Value: pemLike, Name: "KEY"}}, nil))
	if len(got) != 1 || !strings.HasPrefix(got[0], "git ") || !strings.HasSuffix(got[0], " id.pem:2") {
		t.Fatalf("findings = %v", got)
	}
}
