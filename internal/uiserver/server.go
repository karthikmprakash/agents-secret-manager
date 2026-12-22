// Package uiserver serves the embedded desktop UI on authenticated loopback.
package uiserver

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// BuildVersion is set by the CLI before starting the UI. The update check is
// explicit; this value is only used for comparison and the User-Agent.
var BuildVersion = "dev"

//go:embed ui/index.html ui/app.css ui/app.js
var uiFS embed.FS

// page is one self-contained document: index.html with its styles and script
// inlined, so the CSP can pin the script by hash.
var page = buildPage()

func buildPage() []byte {
	read := func(name string) []byte {
		data, err := uiFS.ReadFile("ui/" + name)
		if err != nil {
			panic(err)
		}
		return data
	}
	out := bytes.Replace(read("index.html"), []byte("/* app.css */"), read("app.css"), 1)
	return bytes.Replace(out, []byte("/* app.js */"), read("app.js"), 1)
}

type Server struct {
	http             *http.Server
	URL              string
	token, host, csp string

	// bootstrap is the one-time token in URL. It is exchanged for the session
	// token by the page and then forgotten.
	mu        sync.Mutex
	bootstrap string
}

func Start(port int) (*Server, error) {
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	s := &Server{token: hex.EncodeToString(b[:32]), bootstrap: hex.EncodeToString(b[32:]), host: ln.Addr().String()}
	s.URL = "http://" + s.host + "/?token=" + s.bootstrap
	s.csp = "default-src 'none'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; script-src " + inlineHash(page, "script") + "; style-src 'unsafe-inline'"
	mux := http.NewServeMux()
	// The page is static and holds no user data; every API call needs the session.
	mux.HandleFunc("GET /", s.guard(s.index))
	mux.HandleFunc("POST /api/session", s.guard(s.session))
	mux.HandleFunc("GET /api/state", s.auth(s.state))
	mux.HandleFunc("POST /api/reveal", s.auth(s.reveal))
	mux.HandleFunc("POST /api/update/check", s.auth(s.checkUpdate))
	mux.HandleFunc("POST /api/initialize", s.auth(s.initialize))
	mux.HandleFunc("POST /api/add", s.auth(s.add))
	mux.HandleFunc("POST /api/group", s.auth(s.group))
	mux.HandleFunc("POST /api/service", s.auth(s.service))
	mux.HandleFunc("POST /api/recovery/export", s.auth(s.exportRecovery))
	mux.HandleFunc("POST /api/recovery/inspect", s.auth(s.inspectRecovery))
	mux.HandleFunc("POST /api/recovery/restore", s.auth(s.restoreRecovery))
	mux.HandleFunc("POST /api/remove", s.auth(s.remove))
	mux.HandleFunc("POST /api/rename", s.auth(s.rename))
	mux.HandleFunc("POST /api/rotate", s.auth(s.rotate))
	mux.HandleFunc("POST /api/import", s.auth(s.bulkImport))
	mux.HandleFunc("POST /api/detect", s.auth(s.detect))
	mux.HandleFunc("POST /api/review-detected", s.auth(s.reviewDetected))
	mux.HandleFunc("POST /api/add-detected", s.auth(s.addDetected))
	mux.HandleFunc("GET /api/agents", s.auth(s.agents))
	mux.HandleFunc("GET /api/mcp-config", s.auth(s.mcpConfig))
	mux.HandleFunc("POST /api/setup", s.auth(s.setup))
	mux.HandleFunc("POST /api/doctor", s.auth(s.doctor))
	s.http = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	go func() { _ = s.http.Serve(ln) }()
	return s, nil
}

func inlineHash(page []byte, tag string) string {
	start := bytes.Index(page, []byte("<"+tag+">"))
	if start < 0 {
		return "'none'"
	}
	start += len(tag) + 2
	end := bytes.Index(page[start:], []byte("</"+tag+">"))
	if end < 0 {
		return "'none'"
	}
	sum := sha256.Sum256(page[start : start+end])
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func (s *Server) Close() error { return s.http.Close() }
func (s *Server) matches(token string) bool {
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) == 1
}

// guard applies the checks every request must pass, authenticated or not.
func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", s.csp)
		if r.Host != s.host {
			http.Error(w, "invalid host", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+s.host {
			http.Error(w, "cross-origin request denied", http.StatusForbidden)
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "cross-site request denied", http.StatusForbidden)
			return
		}
		mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Method == "POST" && mediaType != "application/json" {
			writeError(w, 415, fmt.Errorf("use application/json"))
			return
		}
		next(w, r)
	}
}

// auth requires the session token in a header. It is never put in a cookie:
// browsers send cookies to every port on this host, so any other local web
// server the user opened would receive it.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return s.guard(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !s.matches(token) {
			writeError(w, http.StatusUnauthorized, fmt.Errorf("This page is not signed in. Run sm ui again for a new link."))
			return
		}
		next(w, r)
	})
}

// session exchanges the one-time token from the startup link.
func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := decode(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	s.mu.Lock()
	ok := s.bootstrap != "" && subtle.ConstantTimeCompare([]byte(req.Token), []byte(s.bootstrap)) == 1
	if ok {
		s.bootstrap = ""
	}
	s.mu.Unlock()
	if !ok {
		writeError(w, http.StatusUnauthorized, fmt.Errorf("This link was already used. Run sm ui again for a new one."))
		return
	}
	writeJSON(w, 200, map[string]string{"session": s.token})
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
func decode(r *http.Request, v any) error {
	return decodeLimit(r, v, 1<<20)
}

func decodeLimit(r *http.Request, v any, limit int64) error {
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return fmt.Errorf("request exceeds the size limit or could not be read")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("request must contain a JSON object")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("invalid request body")
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return fmt.Errorf("request must contain one JSON object")
	}
	return nil
}
