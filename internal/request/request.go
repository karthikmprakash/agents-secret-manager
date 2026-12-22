// Package request sends one HTTPS request on an agent's behalf, filling in
// credentials that the agent and its commands never receive.
//
// A sensitive value is only sent to hosts its declaration lists. Redirects are
// not followed, so a server cannot forward a credential elsewhere.
package request

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/karthikmprakash/agents-secret-manager/internal/manifest"
	"github.com/karthikmprakash/agents-secret-manager/internal/redact"
	"github.com/karthikmprakash/agents-secret-manager/internal/tpl"
)

// Spec describes a request. Headers, Body, Username and Password may contain
// {{sm:NAME}} placeholders; Method and URL may not.
type Spec struct {
	Method             string
	URL                string
	Headers            map[string]string
	Body               string
	Username, Password string // HTTP basic auth
}

// Prepared is a validated request with its credentials filled in.
type Prepared struct {
	req    *http.Request
	labels map[string]string
	// Secrets lists the names used. Target is safe to log.
	Secrets []string
	Target  string
}

// Response is the redacted result.
type Response struct {
	Status      int
	ContentType string
	Location    string
	Body        string
	Truncated   bool
}

// Lookup returns the stored value for a declared entry.
type Lookup func(manifest.Secret) (value string, found bool, err error)

var hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

// ValidHost accepts an exact lowercase host, optionally with a port.
func ValidHost(h string) bool { return hostPattern.MatchString(h) && !strings.Contains(h, "..") }

var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}

// Prepare validates spec and resolves placeholders. No value is looked up for
// a host its declaration does not allow. redactions holds values to mask in
// the response beyond the ones used here.
func Prepare(spec Spec, m *manifest.Manifest, lookup Lookup, redactions map[string]string) (*Prepared, error) {
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !methods[method] {
		return nil, fmt.Errorf("unsupported method")
	}
	if strings.Contains(spec.URL, "{{") {
		return nil, fmt.Errorf("placeholders are not allowed in the URL; use a header, the body or basic auth")
	}
	u, err := url.Parse(spec.URL)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("url must be a plain https:// URL without credentials")
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("only https:// URLs are supported")
	}
	host := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	}

	p := &Prepared{labels: map[string]string{}, Target: method + " https://" + host + u.EscapedPath()}
	for v, name := range redactions {
		p.labels[v] = name
	}
	used := map[string]bool{}
	resolve := func(name string) (string, error) {
		s, ok := m.Secrets[name]
		if !ok {
			return "", fmt.Errorf("%s is not declared", name)
		}
		if s.Transport != manifest.TransportEnv && s.Transport != manifest.TransportProxy {
			return "", fmt.Errorf("%s uses transport %q and cannot be sent in a request", name, s.Transport)
		}
		if s.IsSensitive() && !allows(s.Hosts, host) {
			return "", fmt.Errorf("%s may not be sent to %s; the user can allow it in a terminal with `sm hosts %s %s`", name, host, name, host)
		}
		value, found, err := lookup(s)
		if err != nil {
			return "", fmt.Errorf("cannot read %s", name)
		}
		if !found {
			return "", fmt.Errorf("%s is declared but missing from the vault", name)
		}
		used[name] = true
		if s.IsSensitive() {
			p.labels[value] = name
		}
		return value, nil
	}
	fill := func(text string) (string, error) { return tpl.Render(text, resolve) }

	body, err := fill(spec.Body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, u.String(), strings.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("invalid request")
	}
	for name, raw := range spec.Headers {
		switch http.CanonicalHeaderKey(name) {
		case "Host", "Accept-Encoding", "Connection", "Content-Length", "Transfer-Encoding", "Te", "Trailer", "Upgrade", "Proxy-Authorization":
			// Accept-Encoding: a compressed body could not be redacted.
			return nil, fmt.Errorf("header %q cannot be set", name)
		}
		value, err := fill(raw)
		if err != nil {
			return nil, err
		}
		req.Header.Set(name, value)
	}
	if spec.Username != "" || spec.Password != "" {
		user, err := fill(spec.Username)
		if err != nil {
			return nil, err
		}
		pass, err := fill(spec.Password)
		if err != nil {
			return nil, err
		}
		req.SetBasicAuth(user, pass)
		if len(used) > 0 {
			p.labels[base64.StdEncoding.EncodeToString([]byte(user+":"+pass))] = "basic-auth"
		}
	}
	for name := range used {
		p.Secrets = append(p.Secrets, name)
	}
	sort.Strings(p.Secrets)
	p.Target = redact.String(p.Target, p.labels)
	p.req = req
	return p, nil
}

func allows(hosts []string, host string) bool {
	for _, h := range hosts {
		if strings.TrimSuffix(strings.ToLower(h), ":443") == host {
			return true
		}
	}
	return false
}

// Do sends the request and returns at most limit bytes of redacted body.
func (p *Prepared) Do(ctx context.Context, transport http.RoundTripper, limit int) (*Response, error) {
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(p.req.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("request failed: %s", redact.String(err.Error(), p.labels))
	}
	defer resp.Body.Close()
	out := &Response{
		Status:      resp.StatusCode,
		ContentType: redact.String(resp.Header.Get("Content-Type"), p.labels),
		Location:    redact.String(resp.Header.Get("Location"), p.labels),
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		out.Body = "(body withheld: encoded response cannot be checked for credentials)"
		return out, nil
	}
	// Read past the limit so a value straddling it is still recognized.
	slack := 0
	for v := range p.labels {
		slack = max(slack, len(v))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit+slack+1)))
	if err != nil {
		return nil, fmt.Errorf("reading the response failed: %s", redact.String(err.Error(), p.labels))
	}
	out.Truncated = len(data) > limit
	text := redact.String(string(data), p.labels)
	if len(text) > limit {
		text = strings.ToValidUTF8(text[:limit], "")
		out.Truncated = true
	}
	if !out.Truncated && !utf8.ValidString(text) {
		text = fmt.Sprintf("(binary body, %d bytes)", len(data))
	}
	out.Body = text
	return out, nil
}
