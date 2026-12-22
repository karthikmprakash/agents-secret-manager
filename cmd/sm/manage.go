package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/request"
	"github.com/karthikmprakash/agents-secret-manager/internal/secrets"
)

// ownerManifest finds the manifest that declares name. Without a scope the
// project entry wins, as it does when secrets are resolved.
func ownerManifest(name, scope string) (path, label string, entry manifest.Secret, err error) {
	if scope != "" && scope != "global" && scope != "project" {
		return "", "", entry, fmt.Errorf("scope must be global or project")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", "", entry, err
	}
	loaded, err := manifest.LoadOptional(cwd)
	if err != nil {
		return "", "", entry, err
	}
	if loaded.Project != nil && scope != "global" {
		if s, ok := loaded.Project.Secrets[name]; ok {
			return loaded.ProjectPath, "project", s, nil
		}
	}
	if loaded.Global != nil && scope != "project" {
		if s, ok := loaded.Global.Secrets[name]; ok {
			return loaded.GlobalPath, "global", s, nil
		}
	}
	return "", "", entry, fmt.Errorf("%s is not declared here — `sm env` lists what is", name)
}

func confirm(question string) bool {
	fmt.Fprint(os.Stderr, question+" [y/N] ")
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(answer))
	return a == "y" || a == "yes"
}

func cmdRm(args []string) error {
	fs := flag.NewFlagSet("sm rm", flag.ContinueOnError)
	scope := fs.String("scope", "", "global or project (default: the entry in effect here)")
	yes := fs.Bool("yes", false, "delete without asking")
	name, err := parseOnePositional(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if name == "" {
		return fmt.Errorf("usage: sm rm NAME [--scope global|project] [--yes]")
	}
	path, label, _, err := ownerManifest(name, *scope)
	if err != nil {
		return err
	}
	if !*yes {
		if !isTerminal(os.Stdin) {
			return fmt.Errorf("no TTY: pass --yes to delete %s", name)
		}
		if !confirm(fmt.Sprintf("Delete %s (%s) and its stored value? This cannot be undone.", name, label)) {
			return fmt.Errorf("nothing deleted")
		}
	}
	kept, err := secrets.Remove(path, name)
	if err != nil {
		return err
	}
	fmt.Printf("%s removed %s %s\n", markOK(), bold(name), dim("· "+label+" · "+shortHome(path)))
	if kept != "" {
		fmt.Println("  " + dim("the stored value was kept: "+kept))
	} else {
		fmt.Println("  " + dim("stored value deleted · revoke the credential with its provider if it is no longer needed"))
	}
	return nil
}

func cmdRename(args []string) error {
	fs := flag.NewFlagSet("sm rename", flag.ContinueOnError)
	scope := fs.String("scope", "", "global or project (default: the entry in effect here)")
	names, err := parseFlagsAndArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(names) != 2 {
		return fmt.Errorf("usage: sm rename OLD NEW [--scope global|project]")
	}
	path, label, _, err := ownerManifest(names[0], *scope)
	if err != nil {
		return err
	}
	if err := secrets.Rename(path, names[0], names[1]); err != nil {
		return err
	}
	fmt.Printf("%s renamed %s %s\n", markOK(), bold(names[0]), dim("→ "+names[1]+" · "+label))
	fmt.Println("  " + dim("the stored value is unchanged · update sm://"+names[0]+" in .env files"))
	return nil
}

func cmdHosts(args []string) error {
	fs := flag.NewFlagSet("sm hosts", flag.ContinueOnError)
	scope := fs.String("scope", "", "global or project (default: the entry in effect here)")
	clear := fs.Bool("clear", false, "allow no hosts")
	proxyOnly := fs.Bool("request-only", false, "also stop injecting it into commands; only secret_request can use it")
	args, err := parseFlagsAndArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(args) == 0 || *clear && len(args) > 1 {
		return fmt.Errorf("usage: sm hosts NAME [HOST...] [--clear] [--request-only]")
	}
	name, hosts := args[0], args[1:]
	path, label, entry, err := ownerManifest(name, *scope)
	if err != nil {
		return err
	}
	if len(hosts) == 0 && !*clear && !*proxyOnly {
		if len(entry.Hosts) == 0 {
			fmt.Printf("%s %s\n", bold(name), dim("· no hosts allowed; secret_request cannot send it"))
			return nil
		}
		fmt.Printf("%s %s\n", bold(name), dim("· "+strings.Join(entry.Hosts, ", ")))
		return nil
	}
	if len(hosts) == 0 && !*clear {
		hosts = entry.Hosts
	}
	for _, h := range hosts {
		if !request.ValidHost(h) {
			return fmt.Errorf("invalid host %q; use an exact lowercase host such as api.stripe.com", h)
		}
	}
	// Choosing where a credential may go is the user's decision, not an agent's.
	if !isTerminal(os.Stdin) || !isTerminal(os.Stderr) {
		return fmt.Errorf("changing allowed hosts needs a person at a terminal")
	}
	question := fmt.Sprintf("Let agents send %s to: %s?", name, strings.Join(hosts, ", "))
	if len(hosts) == 0 {
		question = fmt.Sprintf("Allow no hosts for %s?", name)
	}
	if !confirm(question) {
		return fmt.Errorf("nothing changed")
	}
	if err := secrets.SetHosts(path, name, hosts, *proxyOnly); err != nil {
		return err
	}
	fmt.Printf("%s updated %s %s\n", markOK(), bold(name), dim("· "+label+" · "+shortHome(path)))
	return nil
}
