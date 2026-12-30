package server

import (
	"context"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// Automatic recovery probing for tripped LLM profiles. The circuit breaker skips
// a profile while its cooling-off window is open; this prober sends a tiny
// completion request to every open profile on a fixed interval and re-enables it
// (clears the breaker) only after N consecutive successful probes, so a profile
// that timed out is not silently kept unusable for the 30-minute ladder rung and
// a profile that is still broken stays skipped.
const (
	defaultLLMProbeIntervalSeconds = 30
	defaultLLMProbeSuccesses       = 2
	defaultLLMProbeTimeoutSeconds  = 15
)

func envPositiveInt(name string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func llmProbeInterval() time.Duration {
	return time.Duration(envPositiveInt("ARTEX_LLM_PROBE_INTERVAL_SECONDS", defaultLLMProbeIntervalSeconds)) * time.Second
}

func llmProbeSuccesses() int {
	return envPositiveInt("ARTEX_LLM_PROBE_SUCCESSES", defaultLLMProbeSuccesses)
}

func llmProbeTimeout() time.Duration {
	return time.Duration(envPositiveInt("ARTEX_LLM_PROBE_TIMEOUT_SECONDS", defaultLLMProbeTimeoutSeconds)) * time.Second
}

// llmProfileProber runs the periodic recovery probes. The fields are functions so
// the pass is unit-testable without a server or database.
type llmProfileProber struct {
	profiles    func() ([]*db.LLMProfile, error)
	provider    func(id int64) (llm.Provider, bool)
	health      *llmpool.Registry
	timeout     time.Duration
	successes   int
	backoffBase time.Duration // 0 disables probe scheduling backoff (tests)
	mu          sync.Mutex
	okStreak    map[int64]int
	failStreak  map[int64]int
	nextProbe   map[int64]time.Time
	lastProbed  map[int64]time.Time
}

// probeBackoff returns the delay before probing a still-failing profile again:
// the base interval escalates 1x, 2x, 5x, 10x (capped at 15m) so a dead
// endpoint is not hit and logged every 30 seconds forever.
func probeBackoff(base time.Duration, streak int) time.Duration {
	if base <= 0 {
		return 0
	}
	mult := 1
	switch {
	case streak <= 1:
		mult = 1
	case streak == 2:
		mult = 2
	case streak == 3:
		mult = 5
	default:
		mult = 10
	}
	d := base * time.Duration(mult)
	if d > 15*time.Minute {
		d = 15 * time.Minute
	}
	return d
}

func newLLMProfileProber(s *Server) *llmProfileProber {
	return &llmProfileProber{
		profiles: func() ([]*db.LLMProfile, error) {
			if s.m == nil || s.m.pg == nil {
				return nil, nil
			}
			return s.m.pg.ListProfiles()
		},
		provider: func(id int64) (llm.Provider, bool) {
			prov, _, ok := s.providerForProfile(id)
			return prov, ok
		},
		health:      s.llmHealth,
		timeout:     llmProbeTimeout(),
		successes:   llmProbeSuccesses(),
		backoffBase: llmProbeInterval(),
		okStreak:    map[int64]int{},
		failStreak:  map[int64]int{},
		nextProbe:   map[int64]time.Time{},
		lastProbed:  map[int64]time.Time{},
	}
}

// probeRequest is the smallest possible completion; it only answers "does this
// profile serve a request right now".
func probeLLMProfile(ctx context.Context, prov llm.Provider) error {
	req := llm.CompletionRequest{
		System:    []string{"Reply with OK."},
		Messages:  []llm.Message{llm.UserText("ping")},
		MaxTokens: 8,
	}
	_, _, _, err := prov.Complete(ctx, req)
	return err
}

// probePass probes every not-manually-disabled profile whose breaker is open or
// still carries trip/failure state. A profile is re-enabled after `successes`
// consecutive successful probes. Returns the ids that became healthy.
func (p *llmProfileProber) probePass(ctx context.Context) []int64 {
	if p == nil || p.health == nil {
		return nil
	}
	p.mu.Lock()
	if p.okStreak == nil {
		p.okStreak = map[int64]int{}
	}
	if p.failStreak == nil {
		p.failStreak = map[int64]int{}
	}
	if p.nextProbe == nil {
		p.nextProbe = map[int64]time.Time{}
	}
	p.mu.Unlock()
	profiles, err := p.profiles()
	if err != nil {
		return nil
	}
	snapshot := p.health.Snapshot()
	now := time.Now()
	recovered := []int64{}
	for _, prof := range profiles {
		if prof == nil || prof.Disabled {
			continue
		}
		st, tracked := snapshot[prof.ID]
		if !tracked || (st.Trips == 0 && st.Fails == 0 && st.OpenUntil.IsZero() && !st.Permanent) {
			p.clearScheduling(prof.ID)
			continue
		}
		if st.Permanent {
			// Missing model/credentials never heal by probing; wait for the operator
			// to fix the profile or reset the breaker.
			p.clearScheduling(prof.ID)
			continue
		}
		prov, ok := p.provider(prof.ID)
		if !ok {
			continue
		}
		if p.backoffBase > 0 {
			p.mu.Lock()
			next := p.nextProbe[prof.ID]
			p.mu.Unlock()
			if now.Before(next) {
				continue
			}
		}
		probeCtx, cancel := context.WithTimeout(ctx, p.timeout)
		err := probeLLMProfile(probeCtx, prov)
		cancel()
		if err != nil {
			p.clearStreak(prof.ID)
			p.mu.Lock()
			p.failStreak[prof.ID]++
			streak := p.failStreak[prof.ID]
			if p.backoffBase > 0 {
				p.nextProbe[prof.ID] = now.Add(probeBackoff(p.backoffBase, streak))
			}
			p.mu.Unlock()
			// Keep the profile skipped while it is still broken, with the
			// circuit breaker's own error recording so the UI shows the state.
			p.health.FailProbe(prof.ID, "probe: "+llmpool.TrimErr(err))
			// Log the first failure and then only occasionally so a dead
			// endpoint cannot flood the log every probe interval.
			if streak == 1 || streak%10 == 0 {
				slog.Warn("[llmpool] profile probe failed; keeping profile disabled",
					"profile_id", prof.ID, "name", prof.Name, "reason", llmpool.TrimErr(err), "failures", streak)
			} else {
				slog.Debug("[llmpool] profile probe failed",
					"profile_id", prof.ID, "name", prof.Name, "reason", llmpool.TrimErr(err), "failures", streak)
			}
			continue
		}
		p.mu.Lock()
		delete(p.failStreak, prof.ID)
		delete(p.nextProbe, prof.ID)
		p.okStreak[prof.ID]++
		streak := p.okStreak[prof.ID]
		p.lastProbed[prof.ID] = now
		p.mu.Unlock()
		need := p.successes
		if need <= 0 {
			need = 1
		}
		if streak < need {
			slog.Info("[llmpool] profile probe passed; waiting for confirmation",
				"profile_id", prof.ID, "name", prof.Name, "streak", streak, "needed", need)
			continue
		}
		p.health.Reset(prof.ID)
		p.clearStreak(prof.ID)
		recovered = append(recovered, prof.ID)
		slog.Info("[llmpool] profile probe stable; profile re-enabled",
			"profile_id", prof.ID, "name", prof.Name, "successes", streak)
	}
	return recovered
}

func (p *llmProfileProber) clearStreak(id int64) {
	p.mu.Lock()
	delete(p.okStreak, id)
	p.mu.Unlock()
}

func (p *llmProfileProber) clearScheduling(id int64) {
	p.mu.Lock()
	delete(p.okStreak, id)
	delete(p.failStreak, id)
	delete(p.nextProbe, id)
	p.mu.Unlock()
}

// startLLMProfileProber runs probePass on a fixed interval until ctx ends. The
// env knobs are read once at startup.
func (s *Server) startLLMProfileProber(ctx context.Context) {
	if s == nil || s.llmHealth == nil {
		return
	}
	prober := newLLMProfileProber(s)
	interval := llmProbeInterval()
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	slog.Info("[llmpool] profile recovery prober started",
		"interval", interval.String(), "successes", prober.successes, "timeout", prober.timeout.String())
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				prober.probePass(ctx)
			}
		}
	}()
}
