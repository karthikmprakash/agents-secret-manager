package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/term"

	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/resolve"
	"github.com/karthikmprakash/agents-secret-manager/internal/session"
	"github.com/karthikmprakash/agents-secret-manager/internal/trust"
)

// isTerminal is a variable so tests can stand in for a person at a terminal.
var isTerminal = func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

func cmdTrust(args []string) error {
	fs := flag.NewFlagSet("sm trust", flag.ContinueOnError)
	status := fs.Bool("status", false, "show the approval state without changing it")
	revoke := fs.Bool("revoke", false, "withdraw approval for this project")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 || *status && *revoke {
		return fmt.Errorf("usage: sm trust [--status | --revoke]")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	loaded, err := manifest.LoadOptional(cwd)
	if err != nil {
		return err
	}
	dir := session.Dir(loaded, cwd)

	if *revoke {
		existed, err := trust.Revoke(dir)
		if err != nil {
			return err
		}
		if !existed {
			fmt.Printf("%s this project was not approved\n", markWarn())
			return nil
		}
		fmt.Printf("%s approval withdrawn %s\n", markOK(), dim("· "+shortHome(dir)))
		return nil
	}

	state, err := trust.Check(dir)
	if err != nil {
		return err
	}
	if *status || state == trust.NotNeeded {
		fmt.Printf("%s %s\n", bold(shortHome(dir)), dim("· "+state.String()))
		if !state.OK() {
			return &exitCodeError{code: 1}
		}
		return nil
	}
	if state == trust.Trusted {
		fmt.Printf("%s already approved %s\n", markOK(), dim("· "+shortHome(dir)))
		return nil
	}
	return approveInteractively(loaded, dir, state)
}

// requireTrust approves on the spot when a person is present, and otherwise
// fails with instructions.
func requireTrust(p *session.Project) error {
	err := p.RequireTrust()
	if !errors.Is(err, session.ErrUntrusted) || !isTerminal(os.Stdin) || !isTerminal(os.Stderr) {
		return err
	}
	state, checkErr := trust.Check(p.Dir)
	if checkErr != nil {
		return checkErr
	}
	return approveInteractively(p.Loaded, p.Dir, state)
}

func approveInteractively(loaded *manifest.Loaded, dir string, state trust.State) error {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stderr) {
		return fmt.Errorf("approving a project needs a person at a terminal")
	}
	// Snapshot before reading for display: if a file changes in between, the
	// approval will not match and the project stays blocked.
	hash, err := trust.Snapshot(dir)
	if err != nil {
		return err
	}
	if err := describeProject(os.Stderr, loaded, dir, state); err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, "\nUse these files with your secrets? [y/N] ")
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		return fmt.Errorf("not approved; nothing ran")
	}
	if err := trust.Approve(dir, hash); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s approved %s\n", markOK(), dim("· asks again if these files change"))
	return nil
}

// describeProject shows what the files would do. File content is quoted so it
// cannot write escape sequences to the terminal.
func describeProject(w io.Writer, loaded *manifest.Loaded, dir string, state trust.State) error {
	fmt.Fprintf(w, "%s %s\n", bold("project "+state.String()), dim("· "+shortHome(dir)))
	if loaded.Project != nil {
		fmt.Fprintf(w, "\n%s\n", heading(".agentsecrets.toml uses these vault values"))
		names := make([]string, 0, len(loaded.Project.Secrets))
		for name := range loaded.Project.Secrets {
			names = append(names, name)
		}
		sort.Strings(names)
		merged := loaded.Merged()
		for _, name := range names {
			s := merged.Secrets[name]
			line := fmt.Sprintf("  %s ← %q", name, s.Ref)
			if len(s.Hosts) > 0 {
				line += fmt.Sprintf(" · may be sent to %q", s.Hosts)
			}
			fmt.Fprintln(w, line)
		}
		if len(names) == 0 {
			fmt.Fprintln(w, dim("  none"))
		}
	}
	files, err := trust.Files(dir)
	if err != nil {
		return err
	}
	for _, path := range files {
		if filepath.Base(path) == ".agentsecrets.toml" {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", heading(filepath.Base(path)+" sets"))
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		vars, err := resolve.ParseDotenv(data)
		if err != nil {
			fmt.Fprintf(w, "  %s cannot be parsed\n", markWarn())
			continue
		}
		keys := resolve.Keys(data)
		sort.Strings(keys)
		for _, k := range keys {
			switch u, err := url.Parse(vars[k]); {
			case resolve.UnsafeKey(k):
				fmt.Fprintf(w, "  %s %s %s\n", markWarn(), k, dim("(ignored: can run code)"))
			case strings.HasPrefix(vars[k], "sm://"):
				fmt.Fprintf(w, "  %s ← %q\n", k, vars[k])
			case err == nil && u.Host != "":
				// Endpoints decide where credentials go; plaintext values stay hidden.
				fmt.Fprintf(w, "  %s → %q\n", k, u.Scheme+"://"+u.Hostname())
			default:
				fmt.Fprintf(w, "  %s\n", k)
			}
		}
	}
	return nil
}
