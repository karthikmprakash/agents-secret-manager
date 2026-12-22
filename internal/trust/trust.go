// Package trust records which project files the user has approved.
//
// A repository's .agentsecrets.toml chooses which vault values are used and its
// .env files shape the environment commands run in. Both come from whoever
// wrote the repository, so neither is used until the user approves the exact
// contents. Any change to those files requires approval again.
//
// Approval guards against untrusted repositories. It is not a boundary against
// other processes running as the same OS user.
package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/karthikmprakash/agents-secret-manager/internal/audit"
	"github.com/karthikmprakash/agents-secret-manager/internal/config"
	"github.com/karthikmprakash/agents-secret-manager/internal/safeio"
)

const (
	fileName     = "trust.json"
	manifestName = ".agentsecrets.toml"
)

// State is the approval state of a project directory.
type State int

const (
	NotNeeded State = iota // no project files to approve
	Trusted
	Untrusted // never approved
	Changed   // approved before, contents differ now
)

func (s State) String() string {
	return [...]string{"not needed", "approved", "not approved", "changed since approval"}[s]
}

// OK reports whether project files may be used.
func (s State) OK() bool { return s == NotNeeded || s == Trusted }

type record struct {
	Hash     string `json:"hash"`
	Approved string `json:"approved"`
}

var profileFile = regexp.MustCompile(`^\.env\.[A-Za-z0-9_-]+$`)

// Files lists the project files that influence a run, in a stable order.
func Files(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if name != manifestName && name != ".env" && !profileFile.MatchString(name) {
			continue
		}
		path := filepath.Join(dir, name)
		if fi, err := os.Stat(path); err == nil && fi.IsDir() {
			continue // resolution cannot read a directory either
		}
		out = append(out, path)
	}
	sort.Strings(out)
	return out, nil
}

func fingerprint(dir string) (string, error) {
	files, err := Files(dir)
	if err != nil || len(files) == 0 {
		return "", err
	}
	h := sha256.New()
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		// Lengths keep file boundaries unambiguous.
		fmt.Fprintf(h, "%q %d\n", filepath.Base(path), len(data))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func canonical(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func storePath() (string, error) {
	dir, err := config.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fileName), nil
}

func load() (map[string]record, error) {
	path, err := storePath()
	if err != nil {
		return nil, err
	}
	records := map[string]record{}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return records, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &records); err != nil || records == nil {
		return nil, fmt.Errorf("%s is invalid; move it aside and approve projects again", path)
	}
	return records, nil
}

func update(change func(map[string]record)) error {
	path, err := storePath()
	if err != nil {
		return err
	}
	unlock, err := safeio.Lock(path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	records, err := load()
	if err != nil {
		return err
	}
	change(records)
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return safeio.Write(path, append(data, '\n'), 0o600)
}

// Check compares dir's current project files with the approved contents.
//
// Automation that supplies its own identity (SM_IDENTITY) can opt in with
// SM_TRUST_PROJECT=1. Installed agents never receive either variable.
func Check(dir string) (State, error) {
	hash, err := fingerprint(dir)
	if err != nil {
		return Untrusted, err
	}
	if hash == "" {
		return NotNeeded, nil
	}
	if os.Getenv("SM_TRUST_PROJECT") == "1" && os.Getenv("SM_IDENTITY") != "" {
		return Trusted, nil
	}
	key, err := canonical(dir)
	if err != nil {
		return Untrusted, err
	}
	records, err := load()
	if err != nil {
		return Untrusted, err
	}
	switch r, ok := records[key]; {
	case !ok:
		return Untrusted, nil
	case r.Hash != hash:
		return Changed, nil
	}
	return Trusted, nil
}

// Snapshot returns the fingerprint to pass to Approve, so that what the user
// reviewed is exactly what gets approved.
func Snapshot(dir string) (string, error) { return fingerprint(dir) }

// Approve records the contents identified by hash (from Snapshot).
func Approve(dir, hash string) error {
	key, err := canonical(dir)
	if err != nil {
		return err
	}
	if hash == "" {
		return nil
	}
	if err := log("trust", key); err != nil {
		return err
	}
	return update(func(m map[string]record) {
		m[key] = record{Hash: hash, Approved: time.Now().UTC().Format(time.RFC3339)}
	})
}

// Revoke forgets a project. It reports whether an approval existed.
func Revoke(dir string) (bool, error) {
	key, err := canonical(dir)
	if err != nil {
		return false, err
	}
	existed := false
	err = update(func(m map[string]record) {
		_, existed = m[key]
		delete(m, key)
	})
	if err == nil && existed {
		err = log("untrust", key)
	}
	return existed, err
}

// Projects lists approved project directories.
func Projects() ([]string, error) {
	records, err := load()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(records))
	for dir := range records {
		out = append(out, dir)
	}
	sort.Strings(out)
	return out, nil
}

// Preserve keeps an approved project approved across an edit sm itself makes.
// Call it before the edit and the returned function after. A project that was
// not already approved stays unapproved.
func Preserve(dir string) func() error {
	if state, err := Check(dir); err != nil || state != Trusted {
		return func() error { return nil }
	}
	return func() error {
		hash, err := fingerprint(dir)
		if err != nil || hash == "" {
			return err
		}
		return Approve(dir, hash)
	}
}

func log(action, dir string) error {
	cfg, err := config.Dir()
	if err != nil {
		return err
	}
	return audit.Append(cfg, audit.Entry{
		TS: time.Now().UTC().Format(time.RFC3339), Session: audit.NewSession(),
		Action: action, Cmd: "sm " + action, CWD: dir,
	})
}
