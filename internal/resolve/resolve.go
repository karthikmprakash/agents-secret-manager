// Package resolve turns the manifest, .env files and the process environment
// into the child environment for `sm exec`.
//
// Precedence (lowest to highest): .env, .env.<profile>, .env.local, process
// env. Manifest-declared secrets with transport env/generated are injected
// from the vault under their own name; .env values of the form sm://NAME bind
// an env var to a declared secret. A differing plaintext value for a managed
// name refuses to run unless SM_ALLOW_PLAINTEXT=1; empty and identical values
// are allowed (identical values keep nested `sm exec` calls working).
package resolve

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
)

// Getter is the subset of store.Store that resolution needs.
type Getter interface {
	Get(key string) (value string, found bool, err error)
}

// Options controls resolution.
type Options struct {
	// Profile loads .env.<profile> between .env and .env.local.
	Profile string
	// AllowPlaintext lets a plaintext value override a vault-managed name.
	AllowPlaintext bool
	// Environ overrides the process environment (tests). nil → os.Environ().
	Environ []string
	// Names optionally limits which declared secrets this invocation receives.
	// This is cooperative least privilege, not an authorization boundary.
	Names []string
}

// Result is the resolved child environment.
type Result struct {
	Env        []string          // KEY=VALUE pairs, sorted
	Injected   []string          // manifest secret names injected (sorted)
	DotenvRef  []string          // env vars bound via sm:// refs (sorted)
	Files      []string          // .env files read, lowest precedence first
	FromFiles  int               // vars sourced from .env files
	Secrets    []string          // logical secret names used (sorted); safe to log
	Values     map[string]string // env var → injected value; never log
	Redactions map[string]string // original + override values → labels; never log
	Warnings   []string
}

type layer struct {
	source string
	vars   Dotenv
}

type decl struct {
	value  string
	ref    bool
	source string
}

// Build resolves the child environment for the project that loaded describes.
// projectDir is where the .env files live (the manifest's directory).
func Build(loaded *manifest.Loaded, st Getter, projectDir string, opts Options) (*Result, error) {
	res := &Result{Redactions: map[string]string{}}

	files, err := loadChain(projectDir, opts.Profile)
	if err != nil {
		return nil, err
	}

	layers := make([]layer, 0, len(files)+1)
	for _, f := range files {
		res.Files = append(res.Files, f.path)
		for _, k := range f.vars.dropUnsafe() {
			res.Warnings = append(res.Warnings, fmt.Sprintf("ignored %s from %s: it can change which code a command runs", k, filepath.Base(f.path)))
		}
		layers = append(layers, layer{source: f.path, vars: f.vars})
	}

	environ := opts.Environ
	if environ == nil {
		environ = os.Environ()
	}
	parent := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			parent[k] = v
		}
	}
	layers = append(layers, layer{source: "process env", vars: parent})

	// Effective declaration per var: highest precedence wins. Track lower
	// precedence sm:// declarations that end up shadowed by plaintext.
	effective := map[string]decl{}
	shadowedRef := map[string]decl{}
	for i := len(layers) - 1; i >= 0; i-- {
		for k, v := range layers[i].vars {
			if d, seen := effective[k]; seen {
				if !d.ref && isRef(v) {
					if _, recorded := shadowedRef[k]; !recorded {
						shadowedRef[k] = decl{value: v, ref: true, source: layers[i].source}
					}
				}
				continue
			}
			effective[k] = decl{value: v, ref: isRef(v), source: layers[i].source}
		}
	}

	merged := loaded.Merged()
	// Filtering is broader than delivery: mask any registered, present,
	// sensitive value even if this invocation selects only a subset.
	// sensitive=false config values are injected but never masked.
	for name, s := range merged.Secrets {
		if !s.IsSensitive() {
			continue
		}
		ref, err := manifest.ParseRef(s.Ref)
		if err != nil {
			return nil, err
		}
		val, found, err := st.Get(ref.Path)
		if err != nil {
			return nil, fmt.Errorf("cannot read secret %s", name)
		}
		if found && val != "" {
			if old, ok := res.Redactions[val]; !ok || name < old {
				res.Redactions[val] = name
			}
		}
	}
	if id := parent["SM_IDENTITY"]; id != "" {
		res.Redactions[id] = "SM_IDENTITY"
	}
	selected := map[string]bool{}
	for _, name := range opts.Names {
		s, ok := merged.Secrets[name]
		if !ok {
			return nil, fmt.Errorf("selected secret %s is not declared", name)
		}
		if s.Transport != manifest.TransportEnv {
			return nil, fmt.Errorf("selected secret %s cannot be delivered through env", name)
		}
		selected[name] = true
	}
	wants := func(name string) bool { return len(opts.Names) == 0 || selected[name] }

	// Manifest-declared env secrets are injected under their own name.
	manifestBindings := map[string]string{}
	for name, s := range merged.Secrets {
		if !wants(name) {
			continue
		}
		switch s.Transport {
		case manifest.TransportEnv:
			manifestBindings[name] = name
		case manifest.TransportGen:
			return nil, fmt.Errorf("secret %s uses unimplemented generated delivery; use env with add --generate", name)
		}
	}
	// .env sm:// refs bind an env var to a declared secret.
	refBindings := map[string]string{}
	for k, d := range effective {
		if lower, ok := shadowedRef[k]; ok && !d.ref {
			d = lower
		}
		if !d.ref {
			continue
		}
		logical := strings.TrimPrefix(d.value, "sm://")
		if logical == "" {
			return nil, fmt.Errorf("%s: %s has an empty sm:// reference", d.source, k)
		}
		s, ok := merged.Secrets[logical]
		if !ok {
			return nil, fmt.Errorf("%s: %s references sm://%s, but no [secrets.%s] is declared", d.source, k, logical, logical)
		}
		if !wants(logical) {
			continue
		}
		switch s.Transport {
		case manifest.TransportGen:
			return nil, fmt.Errorf("secret %s: generated delivery is not implemented; generate at add-time with env delivery", logical)
		case manifest.TransportProxy:
			return nil, fmt.Errorf("secret %s: transport \"proxy\" cannot be injected as env (v0.3 broker)", logical)
		case manifest.TransportFile:
			return nil, fmt.Errorf("secret %s: transport \"file\" cannot be injected as env — use sm inject --tpl (M5)", logical)
		}
		if existing, ok := manifestBindings[k]; ok {
			if existing != logical {
				return nil, fmt.Errorf("env var %s is bound to both %s (manifest) and %s (.env)", k, existing, logical)
			}
			continue
		}
		refBindings[k] = logical
	}

	bindings := map[string]string{}
	for k, v := range manifestBindings {
		bindings[k] = v
	}
	for k, v := range refBindings {
		bindings[k] = v
	}

	// Fetch values from the store.
	values := map[string]string{}
	for envName, secretName := range bindings {
		s := merged.Secrets[secretName]
		ref, err := manifest.ParseRef(s.Ref)
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", secretName, err)
		}
		val, found, err := st.Get(ref.Path)
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", secretName, err)
		}
		if !found && !selected[secretName] {
			// A teammate's or stale entry must not block unrelated commands.
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s is declared but missing from the vault; %s is not set", secretName, envName))
			delete(manifestBindings, envName)
			delete(refBindings, envName)
			delete(bindings, envName)
			if d := effective[envName]; s.IsSensitive() && !d.ref && d.value != "" {
				res.Redactions[d.value] = secretName
			}
			continue
		}
		if !found {
			return nil, fmt.Errorf("secret %s is declared but missing from the vault (%s)", secretName, s.Ref)
		}
		values[envName] = val
		if val != "" && s.IsSensitive() {
			res.Redactions[val] = secretName
		}
	}

	// Refuse plaintext shadows of vault-managed names.
	for envName, vaultVal := range values {
		d, ok := effective[envName]
		if !ok || d.ref || d.value == "" || d.value == vaultVal {
			continue
		}
		if opts.AllowPlaintext {
			res.Warnings = append(res.Warnings,
				fmt.Sprintf("%s: plaintext from %s overrides the vault (SM_ALLOW_PLAINTEXT=1)", envName, d.source))
			values[envName] = d.value
			// envName may be an alias, so ask the secret it is bound to.
			if merged.Secrets[bindings[envName]].IsSensitive() {
				res.Redactions[d.value] = bindings[envName]
			}
			continue
		}
		return nil, fmt.Errorf("%s is set in plaintext (%s) but managed by the vault — remove it, or set SM_ALLOW_PLAINTEXT=1 to use the plaintext value", envName, d.source)
	}

	// Assemble the child env: plaintext effective vars + vault values.
	envMap := map[string]string{}
	fromFiles := 0
	for k, d := range effective {
		// Internal vault keys must never reach a subprocess or an agent transcript.
		if k == "SM_IDENTITY" {
			continue
		}
		if s, registered := merged.Secrets[k]; registered && (s.Transport != manifest.TransportEnv || !wants(k)) {
			continue
		}
		if lower, ok := shadowedRef[k]; ok && !wants(strings.TrimPrefix(lower.value, "sm://")) {
			continue
		}
		if d.ref {
			continue
		}
		if _, managed := values[k]; managed {
			continue
		}
		envMap[k] = d.value
		if d.source != "process env" {
			fromFiles++
		}
	}
	for k, v := range values {
		envMap[k] = v
	}
	res.FromFiles = fromFiles

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if p, ok := envMap["PATH"]; ok {
		envMap["PATH"] = withCommonBins(p)
	}
	res.Env = make([]string, 0, len(keys))
	for _, k := range keys {
		res.Env = append(res.Env, k+"="+envMap[k])
	}

	for k := range manifestBindings {
		res.Injected = append(res.Injected, k)
	}
	sort.Strings(res.Injected)
	for k := range refBindings {
		res.DotenvRef = append(res.DotenvRef, k)
	}
	sort.Strings(res.DotenvRef)

	res.Values = values
	used := map[string]bool{}
	for _, secretName := range bindings {
		used[secretName] = true
	}
	for s := range used {
		res.Secrets = append(res.Secrets, s)
	}
	sort.Strings(res.Secrets)
	sort.Strings(res.Warnings)

	return res, nil
}

// withCommonBins appends standard tool directories that GUI-launched processes
// usually miss, preserving the caller's PATH order first.
func withCommonBins(path string) string {
	home, _ := os.UserHomeDir()
	extra := []string{
		"/opt/homebrew/bin",
		"/opt/homebrew/sbin",
		"/usr/local/bin",
		filepath.Join(home, ".local", "bin"),
	}
	have := map[string]bool{}
	for _, p := range filepath.SplitList(path) {
		have[p] = true
	}
	var add []string
	for _, p := range extra {
		if !have[p] {
			add = append(add, p)
		}
	}
	if len(add) == 0 {
		return path
	}
	if path == "" {
		return strings.Join(add, string(os.PathListSeparator))
	}
	return path + string(os.PathListSeparator) + strings.Join(add, string(os.PathListSeparator))
}
