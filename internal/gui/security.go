package gui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	sessionCookie = "overtop_session"
	ticketTTL     = 2 * time.Minute
	// cspPolicy blocks every external origin. 'unsafe-inline' for scripts is still
	// required because the UI uses inline onclick handlers; replacing them with
	// addEventListener lets this be tightened.
	cspPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; " +
		"img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; " +
		"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

// mutatingPaths only accept POST so that a GET (link, image, prefetch) can never change state.
var mutatingPaths = map[string]bool{
	"/api/process/action":     true,
	"/api/thread/action":      true,
	"/api/handle/close":       true,
	"/api/privilege/toggle":   true,
	"/api/procmon/control":    true,
	"/api/governor/update":    true,
	"/api/ports/free":         true,
	"/api/services/control":   true,
	"/api/startup/toggle":     true,
	"/api/toolkit/clean-ram":  true,
	"/api/toolkit/disk-clean": true,
	"/api/toolkit/flush-dns":  true,
	"/api/settings":           true,
	"/api/ui/visibility":      true,
	"/api/ai/explain":         true,
	"/api/ai/advise":          true,
	"/api/incidents/mark":     true,
	"/api/profiles":           true,
	"/api/triage/collect":     true,
	"/api/snapshot/save":      true,
	"/api/process/dump":       true,
	"/api/triage/verify":      true,
	"/api/snapshot/diff":      true,
	"/api/export":             true,
	"/api/scan":               true,
	"/api/reputation":         true,
}

// secure wraps the router with response hardening headers and a Host check that
// defeats DNS rebinding (a hostile page resolving its own name to 127.0.0.1).
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", cspPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func (s *Server) newTicket() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	s.ticketMu.Lock()
	defer s.ticketMu.Unlock()
	s.ticket = hex.EncodeToString(b[:])
	s.ticketExp = time.Now().Add(ticketTTL)
	return s.ticket
}

// consumeTicket validates and burns the one-time launch ticket.
func (s *Server) consumeTicket(t string) bool {
	s.ticketMu.Lock()
	defer s.ticketMu.Unlock()
	ok := s.ticket != "" && time.Now().Before(s.ticketExp) &&
		subtle.ConstantTimeCompare([]byte(t), []byte(s.ticket)) == 1
	if ok {
		s.ticket = ""
	}
	return ok
}

// exchangeTicket turns the one-time ?ticket= of the launch URL into an HttpOnly,
// SameSite=Strict session cookie and redirects to a clean URL, so the session
// token never appears in a URL, history entry or Referer.
func (s *Server) exchangeTicket(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			if t := r.URL.Query().Get("ticket"); t != "" {
				if s.consumeTicket(t) {
					http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: s.token, Path: "/",
						HttpOnly: true, SameSite: http.SameSiteStrictMode})
				}
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// authorize accepts the token in X-OverTop-Token (CLI, MCP, tests) or the session
// cookie. Cookie-authenticated state changes must also carry X-OverTop-CSRF and a
// same-origin Origin, as defense in depth on top of SameSite=Strict.
func (s *Server) authorize(r *http.Request) bool {
	if tok := r.Header.Get("X-OverTop-Token"); tok != "" {
		return subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) == 1
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.token)) != 1 {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if r.Header.Get("X-OverTop-CSRF") != "1" {
			return false
		}
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || u.Host != r.Host {
				return false
			}
		}
	}
	return true
}
