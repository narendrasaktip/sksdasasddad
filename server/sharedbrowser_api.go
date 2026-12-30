package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Shared browser API (Function → Browser in the web UI).
//
//	GET  /api/browser/status   state: running, tabs, who drives it, CAPTCHA seen
//	GET  /api/browser/stream   SSE: status and JPEG frame events of the viewed tab
//	POST /api/browser/start    start the browser (opt-in; optional {task_id|session_id} profile scope)
//	POST /api/browser/control  {action: take|release|select_tab|goto|back|forward|reload|new_tab|close_tab, target}
//	POST /api/browser/input    {events: [...]} mouse, wheel, key and text input (takes control)
//
// All of them sit behind requireAuth like every other /api route.

func (s *Server) registerSharedBrowserRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/browser/status", s.browserStatus)
	mux.HandleFunc("GET /api/browser/stream", s.browserStream)
	mux.HandleFunc("POST /api/browser/start", s.browserStart)
	mux.HandleFunc("POST /api/browser/control", s.browserControl)
	mux.HandleFunc("POST /api/browser/input", s.browserInput)
	mux.HandleFunc("POST /api/browser/cookies/export", s.browserCookiesExport)
}

func (s *Server) browserStatus(w http.ResponseWriter, _ *http.Request) {
	if s.browserPtr() == nil {
		writeJSON(w, 200, SharedBrowserStatus{Tabs: []sbPage{}})
		return
	}
	writeJSON(w, 200, s.browserPtr().Status())
}

// browserStart starts the browser with the proxy the browser MCP row carries, so
// the operator can sign in before any task runs. Optional JSON body {task_id,
// session_id} selects an isolated profile; empty body uses the "operator" scope.
func (s *Server) browserStart(w http.ResponseWriter, r *http.Request) {
	if s.browserPtr() == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	scope := "operator"
	if r.Body != nil {
		var req struct {
			TaskID    int64  `json:"task_id"`
			SessionID string `json:"session_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err == nil {
			switch {
			case req.TaskID > 0:
				scope = fmt.Sprintf("task-%d", req.TaskID)
			case strings.TrimSpace(req.SessionID) != "":
				scope = "session-" + sanitizeProfileScope(req.SessionID)
			}
		}
	}
	proxy, caCertPath := "", ""
	if s.m != nil && s.m.pg != nil {
		if servers, err := s.m.pg.ListMCP(); err == nil {
			for _, m := range servers {
				if isSharedBrowserMCP(m) {
					proxy, caCertPath = browserMCPProxy(jsonStrSlice(m.Args), jsonStrMap(m.Env))
					break
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if err := s.browserPtr().Ensure(ctx, scope, proxy, caCertPath, ""); err != nil {
		writeErr(w, 500, "start the shared browser: "+err.Error())
		return
	}
	writeJSON(w, 200, s.browserPtr().Status())
}

func (s *Server) browserControl(w http.ResponseWriter, r *http.Request) {
	if s.browserPtr() == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	var req struct {
		Action string `json:"action"`
		Target string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var err error
	switch req.Action {
	case "take":
		s.browser.SetOperator(true)
	case "release":
		s.browser.SetOperator(false)
	case "select_tab":
		err = s.browser.SelectTab(req.Target)
	case "goto", "back", "forward", "reload", "new_tab", "close_tab":
		err = s.browser.Navigate(ctx, req.Action, req.Target)
	default:
		writeErr(w, 400, fmt.Sprintf("unknown action %q", req.Action))
		return
	}
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, s.browserPtr().Status())
}

func (s *Server) browserCookiesExport(w http.ResponseWriter, r *http.Request) {
	if s.browserPtr() == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	if s.m == nil {
		writeErr(w, 500, "task data directory unavailable")
		return
	}
	var req struct {
		TaskID string `json:"task_id"`
		Host   string `json:"host"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	taskID := strings.TrimSpace(req.TaskID)
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`).MatchString(taskID) {
		writeErr(w, 400, "task_id is required and must be a task id")
		return
	}
	host := normalizeCookieHost(req.Host)
	if host == "" || strings.ContainsAny(host, "/\\ ") {
		writeErr(w, 400, "host is required (e.g. target.example)")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	cookies, err := s.browserPtr().ExportCookies(ctx, host)
	if err != nil {
		writeErr(w, 409, "export cookies from the shared browser: "+err.Error())
		return
	}
	if len(cookies) == 0 {
		writeErr(w, 404, fmt.Sprintf("no cookies found in the shared browser for %s", host))
		return
	}
	taskDir := filepath.Join(s.m.dir, "tasks", taskID)
	count := agent.MergeWafCookieMap(taskID, host, taskDir, cookies)
	uaSaved := false
	if ua, uaErr := s.browserPtr().CurrentUserAgent(ctx); uaErr == nil {
		uaSaved = agent.MergeWafUA(taskID, host, taskDir, ua)
	}
	names := make([]string, 0, len(cookies))
	for name := range cookies {
		names = append(names, name)
	}
	sort.Strings(names)
	writeJSON(w, 200, map[string]any{
		"ok": true, "task_id": taskID, "host": host,
		"exported": count, "cookie_names": names, "user_agent_saved": uaSaved,
	})
}

func normalizeCookieHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			raw = u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func (s *Server) browserInput(w http.ResponseWriter, r *http.Request) {
	if s.browserPtr() == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	var req struct {
		Events []sbInput `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if len(req.Events) > 200 {
		writeErr(w, 400, "too many events in one request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.browser.Input(ctx, req.Events); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	w.WriteHeader(204)
}

// browserStream is the live view: one status event on connect and on every
// change, and a frame event per screencast frame of the viewed tab.
func (s *Server) browserStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	tok := extractToken(r)
	if !s.sessionOK(tok) {
		writeErr(w, 401, "token is invalid or expired")
		return
	}
	if s.browserPtr() == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	// A long-lived stream must not be cut by the server's write timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := s.browser.Subscribe()
	defer unsub()
	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", ev)
			flusher.Flush()
		case <-ping.C:
			if !s.sessionOK(tok) {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// Shared browser runtime toggle (Settings → Shared browser). The DB setting
// shared_browser overrides the startup flag/env for this install; the browser
// pointer is read through browserPtr so agent tools assembled before the toggle
// still see the live instance.
const settingSharedBrowser = "shared_browser"

func (s *Server) browserPtr() *sharedBrowser {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	return s.browser
}

func (s *Server) sharedBrowserEnabled() bool {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	return s.sharedBrowserOn
}

// newSharedBrowserForServer builds the shared browser with the server's
// profile dir, privilege and stealth-aware launch callback.
func (s *Server) newSharedBrowserForServer() *sharedBrowser {
	if s.m == nil {
		return nil
	}
	return newSharedBrowser(s.ctx, sharedBrowserConfig{
		ProfileDir:          filepath.Join(s.m.dir, sharedBrowserProfileDir),
		Priv:                s.execPriv,
		OperatorLockTimeout: s.sharedBrowserLockTimeout,
		Headed:              s.sharedBrowserHeaded,
		StealthEnabled: func() bool {
			return s.m.pg != nil && s.m.pg.GetBool(settingStealthMode, false)
		},
	})
}

func (s *Server) enableSharedBrowser() {
	s.browserMu.Lock()
	if s.sharedBrowserOn && s.browser != nil {
		s.browserMu.Unlock()
		return
	}
	if s.browser == nil {
		s.browser = s.newSharedBrowserForServer()
	}
	s.sharedBrowserOn = true
	s.browserMu.Unlock()
}

func (s *Server) disableSharedBrowser() {
	s.browserMu.Lock()
	b := s.browser
	s.browser = nil
	s.sharedBrowserOn = false
	s.browserMu.Unlock()
	if b != nil {
		b.Stop()
	}
}

// applySharedBrowserSetting applies a UI/env toggle and persists the DB setting.
func (s *Server) applySharedBrowserSetting(on bool) {
	if s.m != nil && s.m.pg != nil {
		_ = s.m.pg.SetBool(settingSharedBrowser, on)
	}
	if on {
		s.enableSharedBrowser()
	} else {
		s.disableSharedBrowser()
	}
}

// startupSharedBrowser resolves the effective startup state: DB setting wins
// when present, else the flag/env value.
func startupSharedBrowser(pg *db.DB, fallback bool) bool {
	if pg != nil {
		if v, ok, err := pg.GetSetting(settingSharedBrowser); err == nil && ok {
			v = strings.ToLower(strings.TrimSpace(v))
			if v == "true" || v == "1" || v == "on" {
				return true
			}
			if v == "false" || v == "0" || v == "off" {
				return false
			}
		}
	}
	return fallback
}
