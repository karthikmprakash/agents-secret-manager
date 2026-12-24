package scan

import (
	"bytes"
	"encoding/json"
	"strings"
)

// matcher finds one secret in text that arrives line by line. A multi-line
// value (a PEM key, a JSON credential) shows up either spread over consecutive
// lines or escaped onto a single line, as in transcripts and quoted .env values.
type matcher struct {
	name   string
	inline []string // forms that fit on one line
	lines  []string // trimmed lines of a multi-line value, else nil
	active []partial
}

// partial is a multi-line match in progress.
type partial struct {
	next  int // index into lines expected next
	start int // line number where the match began
}

func newMatcher(sec Secret) *matcher {
	m := &matcher{name: sec.Name}
	// Stored values often end in a newline that a copy does not have.
	value := strings.Trim(sec.Value, "\r\n")
	unix := strings.ReplaceAll(value, "\r\n", "\n")
	seen := map[string]bool{"": true}
	add := func(form string) {
		if !seen[form] && !strings.Contains(form, "\n") {
			seen[form] = true
			m.inline = append(m.inline, form)
		}
	}
	for _, form := range []string{value, unix} {
		add(form)
		add(strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(form))
		// Escaped once in JSON, twice when a transcript embeds a JSON document.
		once := jsonEscape(form)
		add(once)
		add(jsonEscape(once))
	}
	if strings.Contains(unix, "\n") {
		for _, line := range strings.Split(strings.TrimSpace(unix), "\n") {
			m.lines = append(m.lines, strings.TrimSpace(line))
		}
	}
	return m
}

func jsonEscape(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(s) != nil {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(b.String(), "\n"), `"`), `"`)
}

// feed consumes the next line and returns the line number where a match
// started. Indentation is ignored so YAML blocks and heredocs match too.
func (m *matcher) feed(line string, lineNo int) (start int, found bool) {
	for _, form := range m.inline {
		if strings.Contains(line, form) {
			m.active = m.active[:0]
			return lineNo, true
		}
	}
	if len(m.lines) < 2 {
		return 0, false
	}
	trimmed := strings.TrimSpace(line)
	kept := m.active[:0]
	for _, p := range m.active {
		want := m.lines[p.next]
		if p.next == len(m.lines)-1 {
			// The last line may be followed by a closing quote or delimiter.
			if strings.HasPrefix(trimmed, want) {
				m.active = m.active[:0]
				return p.start, true
			}
		} else if trimmed == want {
			kept = append(kept, partial{next: p.next + 1, start: p.start})
		}
	}
	// The first line may follow an assignment such as KEY=".
	if strings.HasSuffix(trimmed, m.lines[0]) {
		kept = append(kept, partial{next: 1, start: lineNo})
	}
	m.active = kept
	return 0, false
}

func (m *matcher) reset() { m.active = m.active[:0] }
