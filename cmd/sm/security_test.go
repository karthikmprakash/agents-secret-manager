package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/karthikmprakash/agents-secret-manager/internal/audit"
	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/secrets"
	"github.com/karthikmprakash/agents-secret-manager/internal/trust"
)

// TestMain lets a test run this binary as the real sm.
func TestMain(m *testing.M) {
	if os.Getenv("SM_TEST_AS_CLI") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func seed(t *testing.T, target string, inputs ...secrets.Input) {
	t.Helper()
	if err := secrets.Initialize(); err != nil {
		t.Fatal(err)
	}
	if target == "" {
		target, _ = manifest.GlobalPath()
	}
	if err := secrets.AddBatch(target, inputs, false); err != nil {
		t.Fatal(err)
	}
}

func TestGetRefusesToWriteToAPipe(t *testing.T) {
	cliFixture(t)
	seed(t, "", secrets.Input{Name: "TOKEN", Value: "never-in-a-pipe"})
	out, err := captureOutput(t, func() error { return cmdGet([]string{"TOKEN"}) })
	if err == nil || strings.Contains(out, "never-in-a-pipe") {
		t.Fatalf("value written to a pipe: %q", out)
	}
	real := isTerminal
	isTerminal = func(*os.File) bool { return true }
	defer func() { isTerminal = real }()
	out, err = captureOutput(t, func() error { return cmdGet([]string{"TOKEN"}) })
	if err != nil || !strings.Contains(out, "never-in-a-pipe") {
		t.Fatalf("terminal use broken: %v", err)
	}
}

func TestInjectCleansUpAfterHangup(t *testing.T) {
	dir := cliFixture(t)
	seed(t, "", secrets.Input{Name: "TOKEN", Value: "on-disk-briefly"})
	if err := os.WriteFile("t.tpl", []byte("k={{sm:TOKEN}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTERM} {
		cmd := exec.Command(os.Args[0], "inject", "--tpl", "t.tpl", "--out", "out.cfg", "--", "sleep", "30")
		cmd.Env = append(os.Environ(), "SM_TEST_AS_CLI=1")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "out.cfg")
		deadline := time.Now().Add(10 * time.Second)
		for {
			if data, _ := os.ReadFile(out); len(data) > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("file never appeared")
			}
			time.Sleep(10 * time.Millisecond)
		}
		_ = cmd.Process.Signal(sig)
		_ = cmd.Wait()
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("%v left the plaintext file behind", sig)
		}
	}
}

func TestApprovalSurvivesOnlySmEdits(t *testing.T) {
	dir := cliFixture(t)
	if err := cmdInit(nil); err != nil {
		t.Fatal(err)
	}
	check := func(want trust.State) {
		t.Helper()
		if got, err := trust.Check(dir); err != nil || got != want {
			t.Fatalf("state = %v (%v), want %v", got, err, want)
		}
	}
	check(trust.Trusted)
	if err := cmdAdd([]string{"TOKEN", "--generate", "hex/16"}); err != nil {
		t.Fatal(err)
	}
	check(trust.Trusted)
	if err := os.WriteFile(".env", []byte("PLAIN=some-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(trust.Changed)
	if err := cmdExec([]string{"--", "true"}); err == nil {
		t.Fatal("ran with an unreviewed .env")
	}
	// sm editing an unapproved project must not approve it.
	if err := cmdImport([]string{"--all"}); err != nil {
		t.Fatal(err)
	}
	check(trust.Changed)
	if err := cmdTrust(nil); err == nil {
		t.Fatal("approved without a terminal")
	}
}

func TestRemoveKeepsSharedValues(t *testing.T) {
	dir := cliFixture(t)
	if err := cmdInit(nil); err != nil {
		t.Fatal(err)
	}
	seed(t, "", secrets.Input{Name: "SHARED", Value: "shared-value"}, secrets.Input{Name: "SOLO", Value: "solo-value"})
	project := filepath.Join(dir, ".agentsecrets.toml")
	if err := manifest.AppendSecret(project, "ALIAS", manifest.Secret{Ref: "vault://global/SHARED"}); err != nil {
		t.Fatal(err)
	}
	global, _ := manifest.GlobalPath()
	if err := cmdRm([]string{"SOLO"}); err == nil {
		t.Fatal("deleted without confirmation")
	}
	if kept, err := secrets.Remove(global, "SHARED"); err != nil || kept == "" {
		t.Fatalf("value still used by a project was deleted: %q %v", kept, err)
	}
	if kept, err := secrets.Remove(global, "SOLO"); err != nil || kept != "" {
		t.Fatalf("unused value kept: %q %v", kept, err)
	}
	// The name is free again.
	seed(t, "", secrets.Input{Name: "SOLO", Value: "second"})
}

func TestRenameThenReuseName(t *testing.T) {
	cliFixture(t)
	seed(t, "", secrets.Input{Name: "A", Value: "first"})
	if err := cmdRename([]string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	seed(t, "", secrets.Input{Name: "A", Value: "second"})
	global, _ := manifest.GlobalPath()
	m, err := manifest.Load(global)
	if err != nil || m.Secrets["A"].Ref == m.Secrets["B"].Ref {
		t.Fatalf("names share a value: %+v %v", m, err)
	}
	if err := cmdRename([]string{"A", "B"}); err == nil {
		t.Fatal("rename overwrote another entry")
	}
}

func TestLogRepair(t *testing.T) {
	dir := cliFixture(t)
	seed(t, "", secrets.Input{Name: "TOKEN", Value: "value"})
	cfg := filepath.Join(dir, "config")
	path := audit.Path(cfg)
	intact, _ := os.ReadFile(path)
	for name, damaged := range map[string]string{
		"torn":   string(intact) + `{"ts":`,
		"broken": strings.Replace(string(intact), `"action":"store"`, `"action":"other"`, 1) + string(intact),
	} {
		if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := cmdExec([]string{"--", "true"}); err == nil || !strings.Contains(err.Error(), "sm log repair") && name == "torn" {
			t.Fatalf("%s: want a pointer to repair, got %v", name, err)
		}
		archive, err := audit.Repair(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if kept, _ := os.ReadFile(archive); string(kept) != damaged {
			t.Fatalf("%s: original not preserved", name)
		}
		if _, err := audit.Verify(cfg); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := cmdExec([]string{"--", "true"}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if archive, err := audit.Repair(cfg); err != nil || archive != "" {
		t.Fatal("intact log was changed")
	}
}
