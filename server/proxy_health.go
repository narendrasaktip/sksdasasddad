package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/outbound"
)

const proxyHealthCanary = "api.ipify.org:443"

type ProxyHealthEntry struct {
	Proxy     string    `json:"proxy"`
	OK        bool      `json:"ok"`
	LatencyMS int64     `json:"latency_ms,omitempty"`
	Error     string    `json:"error,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	rawURL    string
}

type proxyHealthCache struct {
	mu        sync.RWMutex
	raw       string
	entries   []ProxyHealthEntry
	checkedAt time.Time
	stop      chan struct{}
	stopOnce  sync.Once
}

func (m *Manager) startProxyHealthLoop() {
	m.proxyHealth = &proxyHealthCache{stop: make(chan struct{})}
	go func() {
		m.refreshProxyHealth(context.Background())
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-m.proxyHealth.stop:
				return
			case <-t.C:
				m.refreshProxyHealth(context.Background())
			}
		}
	}()
}

func (m *Manager) stopProxyHealthLoop() {
	if m != nil && m.proxyHealth != nil {
		m.proxyHealth.stopOnce.Do(func() { close(m.proxyHealth.stop) })
	}
}

// GlobalProxyPool returns the full configured proxy pool (all comma-separated
// entries). GlobalProxy returns only the first entry for single-proxy env vars.
func (m *Manager) GlobalProxyPool() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return strings.TrimSpace(m.globalProxy)
}

// HealthyGlobalProxy returns only currently healthy upstream URLs, joined for
// the comma-separated egress pool. If the health snapshot is empty or every
// proxy is marked dead, it falls back to the full configured pool so the
// in-container pool can still rotate/retry and emit actionable errors.
func (m *Manager) HealthyGlobalProxy() string {
	if m == nil || m.proxyHealth == nil {
		return ""
	}
	raw := m.GlobalProxyPool()
	if raw == "" {
		return ""
	}
	m.proxyHealth.mu.RLock()
	same := m.proxyHealth.raw == raw
	entries := append([]ProxyHealthEntry(nil), m.proxyHealth.entries...)
	m.proxyHealth.mu.RUnlock()
	if !same || len(entries) == 0 {
		return raw
	}
	healthy := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.OK && e.rawURL != "" {
			healthy = append(healthy, e.rawURL)
		}
	}
	if len(healthy) == 0 {
		return raw
	}
	return strings.Join(healthy, ",")
}

func (m *Manager) GlobalProxyAllUnhealthy() bool {
	if m == nil || m.proxyHealth == nil {
		return false
	}
	raw := m.GlobalProxyPool()
	if raw == "" {
		return false
	}
	m.proxyHealth.mu.RLock()
	same := m.proxyHealth.raw == raw
	entries := append([]ProxyHealthEntry(nil), m.proxyHealth.entries...)
	m.proxyHealth.mu.RUnlock()
	if !same || len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if e.OK {
			return false
		}
	}
	return true
}

func (m *Manager) refreshProxyHealth(ctx context.Context) {
	if m == nil || m.proxyHealth == nil {
		return
	}
	raw := m.GlobalProxyPool()
	if raw == "" {
		m.proxyHealth.mu.Lock()
		m.proxyHealth.raw = ""
		m.proxyHealth.entries = nil
		m.proxyHealth.checkedAt = time.Now()
		m.proxyHealth.mu.Unlock()
		return
	}
	urls, err := outbound.Parse(raw)
	if err != nil {
		return
	}
	entries := make([]ProxyHealthEntry, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		go func(i int, u *url.URL) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			start := time.Now()
			entry := ProxyHealthEntry{Proxy: u.Redacted(), rawURL: u.String(), CheckedAt: start}
			p := &outbound.Pool{}
			conn, derr := p.DialOne(ctx, u, proxyHealthCanary)
			entry.LatencyMS = time.Since(start).Milliseconds()
			if derr != nil {
				entry.Error = derr.Error()
			} else {
				_ = conn.Close()
				entry.OK = true
			}
			entries[i] = entry
		}(i, u)
	}
	wg.Wait()
	m.proxyHealth.mu.Lock()
	m.proxyHealth.raw = raw
	m.proxyHealth.entries = entries
	m.proxyHealth.checkedAt = time.Now()
	m.proxyHealth.mu.Unlock()
}

func (s *Server) globalProxyStatus(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.proxyHealth == nil {
		writeJSON(w, 200, map[string]any{"ok_count": 0, "total": 0, "results": []ProxyHealthEntry{}})
		return
	}
	m := s.m
	m.proxyHealth.mu.RLock()
	entries := append([]ProxyHealthEntry(nil), m.proxyHealth.entries...)
	checked := m.proxyHealth.checkedAt
	raw := m.proxyHealth.raw
	m.proxyHealth.mu.RUnlock()
	okCount := 0
	for _, e := range entries {
		if e.OK {
			okCount++
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok": okCount > 0, "ok_count": okCount, "total": len(entries),
		"checked_at": checked, "stale": raw != m.GlobalProxyPool(),
		"results": entries,
	})
}
