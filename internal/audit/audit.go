// Package audit implements the append-only, hash-chained audit log.
//
// Entries are JSONL. Each line carries the SHA-256 of the previous line, so
// interior edits and reordering are detectable. Truncation of the tail and
// edits to the last line are not detectable without an external anchor.
package audit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/karthikmprakash/agents-secret-manager/internal/safeio"
)

const fileName = "audit.jsonl"

// Entry is one audit line. Values are never recorded — names only.
type Entry struct {
	TS      string   `json:"ts"`
	Session string   `json:"session"`
	Cmd     string   `json:"cmd"`
	Secrets []string `json:"secrets,omitempty"`
	Action  string   `json:"action"`
	CWD     string   `json:"cwd"`
	Prev    string   `json:"prev"`
}

// Path returns the audit log location inside dir.
func Path(dir string) string { return filepath.Join(dir, fileName) }

// NewSession returns a short random session id.
func NewSession() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(b)
}

// Append links e to the previous entry and appends it to the log.
func Append(dir string, e Entry) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(Path(dir), os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return err
	}

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	data, err := os.ReadFile(f.Name())
	if err != nil {
		return err
	}
	lines := splitLines(data)
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return fmt.Errorf("audit log has an incomplete last entry; run `sm log repair`")
	}
	if _, err := verifyLines(lines); err != nil {
		return err
	}
	if len(lines) > 0 {
		e.Prev = Hash(lines[len(lines)-1])
	}

	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// Repair makes a damaged log usable again. The original bytes are kept in the
// returned archive. A torn last entry is dropped; if the chain itself is
// broken, a new log starts. The first entry afterwards names the archive and
// its hash, so the repair stays visible. An intact log returns "".
func Repair(dir string) (string, error) {
	f, err := os.OpenFile(Path(dir), os.O_RDWR, 0o600)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return "", err
	}
	archive, sum, err := repairLocked(dir, f)
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if err != nil || archive == "" {
		return "", err
	}
	return archive, Append(dir, Entry{
		TS: time.Now().UTC().Format(time.RFC3339), Session: NewSession(), Action: "repair",
		Cmd: "sm log repair: original kept as " + filepath.Base(archive) + " " + sum,
	})
}

func repairLocked(dir string, f *os.File) (archive, sum string, err error) {
	data, err := os.ReadFile(Path(dir))
	if err != nil {
		return "", "", err
	}
	keep := strings.LastIndexByte(string(data), '\n') + 1
	_, chainErr := verifyLines(splitLines(data[:keep]))
	if chainErr == nil && keep == len(data) {
		return "", "", nil
	}
	if chainErr != nil {
		keep = 0
	}
	archive = Path(dir) + ".damaged-" + time.Now().UTC().Format("20060102T150405.000000000")
	if err := safeio.Write(archive, data, 0o600); err != nil {
		return "", "", err
	}
	if err := f.Truncate(int64(keep)); err != nil {
		return "", "", err
	}
	return archive, Hash(string(data)), f.Sync()
}

// Read returns all entries.
func Read(dir string) ([]Entry, error) {
	data, err := os.ReadFile(Path(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	lines := splitLines(data)
	out := make([]Entry, 0, len(lines))
	for i, line := range lines {
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("audit line %d: %w", i+1, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// Verify walks the hash chain and returns the number of entries.
func Verify(dir string) (int, error) {
	data, err := os.ReadFile(Path(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return 0, fmt.Errorf("audit log has an incomplete last entry")
	}
	return verifyLines(splitLines(data))
}

func verifyLines(lines []string) (int, error) {
	prev := ""
	for i, line := range lines {
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return i, fmt.Errorf("line %d: invalid JSON", i+1)
		}
		if e.Prev != prev {
			return i, fmt.Errorf("line %d: chain broken", i+1)
		}
		prev = Hash(line)
	}
	return len(lines), nil
}

// Hash returns "sha256:<hex>" for a line (without its trailing newline).
func Hash(line string) string {
	sum := sha256.Sum256([]byte(line))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func splitLines(data []byte) []string {
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}
