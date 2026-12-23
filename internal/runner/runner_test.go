package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func script(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEnvironmentStripsIdentity(t *testing.T) {
	got := Environment([]string{"A=1", "SM_IDENTITY=x", "SM_IDENTITY_NOTE=keep"})
	if !slices.Equal(got, []string{"A=1", "SM_IDENTITY_NOTE=keep"}) {
		t.Fatalf("Environment = %v", got)
	}
}

func TestCommandUsesChildPathAndSkipsRelativeEntries(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	script(t, dir, "sm-test-tool")
	script(t, filepath.Join(dir, "bin"), "sm-test-tool")
	want := script(t, filepath.Join(dir, "trusted"), "sm-test-tool")
	for _, relative := range []string{"", ".", "./", "bin", "./bin"} {
		path := relative + string(os.PathListSeparator) + filepath.Dir(want)
		if got := Command([]string{"sm-test-tool"}, []string{"PATH=" + path}).Path; got != want {
			t.Errorf("PATH=%q resolved to %q, want %q", path, got, want)
		}
	}
}

func TestExitCode(t *testing.T) {
	for script, want := range map[string]int{"exit 0": 0, "exit 3": 3, "kill -TERM $$": 143, "kill -KILL $$": 137} {
		code, ok := ExitCode(exec.Command("/bin/sh", "-c", script).Run())
		if !ok || code != want {
			t.Errorf("%q = %d %v, want %d", script, code, ok, want)
		}
	}
	if _, ok := ExitCode(exec.Command("/nonexistent/sm-test").Run()); ok {
		t.Error("a command that never started has no exit code")
	}
}

// The parent must survive a relayed signal so its deferred cleanup still runs.
func TestRunRelaysSignalsAndReturns(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGTERM, syscall.SIGQUIT} {
		ready, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/bin/sh", "-c", "echo ready; exec sleep 10")
		cmd.Stdout = w
		go func() {
			_, _ = ready.Read(make([]byte, 1))
			_ = syscall.Kill(os.Getpid(), sig)
		}()
		code, ok := ExitCode(Run(cmd))
		w.Close()
		ready.Close()
		if !ok || code != 128+int(sig) {
			t.Errorf("%v: code = %d %v, want %d", sig, code, ok, 128+int(sig))
		}
	}
}
