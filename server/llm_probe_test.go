package server

import (
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

type fakeProbeProvider struct {
	fail   error
	called int
}

func (f *fakeProbeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	f.called++
	if f.fail != nil {
		return llm.Message{}, "", llm.Usage{}, f.fail
	}
	return llm.Message{}, "stop", llm.Usage{}, nil
}

func (f *fakeProbeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestLLMProfileProberRecoversAfterConsecutiveSuccesses(t *testing.T) {
	reg := llmpool.NewRegistry(nil, nil)
	now := time.Now()
	reg.Restore(1, llmpool.State{Trips: 1, OpenUntil: now.Add(30 * time.Minute), LastError: "timeout"})
	reg.Restore(2, llmpool.State{Trips: 1, OpenUntil: now.Add(30 * time.Minute)})
	reg.Restore(3, llmpool.State{Trips: 1, OpenUntil: now.Add(30 * time.Minute)})
	providers := map[int64]*fakeProbeProvider{
		1: {fail: errors.New("i/o timeout")},
		2: {},
		3: {},
	}
	profiles := []*db.LLMProfile{
		{ID: 1, Name: "flaky"},
		{ID: 2, Name: "recovered"},
		{ID: 3, Name: "manually-disabled", Disabled: true},
	}
	p := &llmProfileProber{
		profiles:   func() ([]*db.LLMProfile, error) { return profiles, nil },
		provider:   func(id int64) (llm.Provider, bool) { prov, ok := providers[id]; return prov, ok },
		health:     reg,
		timeout:    time.Second,
		successes:  2,
		okStreak:   map[int64]int{},
		lastProbed: map[int64]time.Time{},
	}
	ctx := context.Background()

	// Pass 1: profile 1 fails (stays open), profile 2 counts 1 success, profile 3
	// is skipped because it is manually disabled.
	if got := p.probePass(ctx); len(got) != 0 {
		t.Fatalf("unexpected recovery on pass 1: %v", got)
	}
	if !reg.IsOpen(1) || !reg.IsOpen(2) {
		t.Fatal("open profiles must stay open until confirmed stable")
	}
	if providers[3].called != 0 {
		t.Fatal("manually disabled profile must not be probed")
	}
	if providers[1].called != 1 || providers[2].called != 1 {
		t.Fatalf("probe calls: p1=%d p2=%d", providers[1].called, providers[2].called)
	}
	if st := reg.Get(1); st.Trips < 1 || !st.Open() || st.LastError == "" {
		t.Fatalf("failed probe must keep/extend the breaker: %+v", st)
	}

	// Profile 1 keeps failing; profile 2 succeeds again -> re-enabled.
	providers[1].fail = errors.New("still down")
	got := p.probePass(ctx)
	if len(got) != 1 || got[0] != 2 {
		t.Fatalf("recovered=%v, want [2]", got)
	}
	if reg.IsOpen(2) {
		t.Fatal("profile 2 should be healthy after consecutive successful probes")
	}
	if st := reg.Get(2); st.Trips != 0 || st.Fails != 0 {
		t.Fatalf("profile 2 state not cleared: %+v", st)
	}
	if !reg.IsOpen(1) {
		t.Fatal("still-failing profile must remain open")
	}
}

func TestLLMProfileProberBacksOffAndDoesNotProbeEveryTick(t *testing.T) {
	reg := llmpool.NewRegistry(nil, nil)
	reg.Restore(1, llmpool.State{Trips: 1, OpenUntil: time.Now().Add(30 * time.Minute)})
	prov := &fakeProbeProvider{fail: errors.New("context deadline exceeded")}
	p := &llmProfileProber{
		profiles:    func() ([]*db.LLMProfile, error) { return []*db.LLMProfile{{ID: 1, Name: "dead"}}, nil },
		provider:    func(int64) (llm.Provider, bool) { return prov, true },
		health:      reg,
		timeout:     time.Second,
		successes:   2,
		backoffBase: time.Minute,
		okStreak:    map[int64]int{},
		failStreak:  map[int64]int{},
		nextProbe:   map[int64]time.Time{},
		lastProbed:  map[int64]time.Time{},
	}
	ctx := context.Background()
	p.probePass(ctx)
	p.probePass(ctx)
	p.probePass(ctx)
	if prov.called != 1 {
		t.Fatalf("failing profile was probed %d times, want 1 within backoff window", prov.called)
	}
	if !reg.IsOpen(1) {
		t.Fatal("profile must stay open after failed probe")
	}
}

func TestLLMProfileProberIgnoresHealthyProfiles(t *testing.T) {
	reg := llmpool.NewRegistry(nil, nil)
	prov := &fakeProbeProvider{}
	p := &llmProfileProber{
		profiles:   func() ([]*db.LLMProfile, error) { return []*db.LLMProfile{{ID: 9, Name: "ok"}}, nil },
		provider:   func(int64) (llm.Provider, bool) { return prov, true },
		health:     reg,
		timeout:    time.Second,
		successes:  2,
		okStreak:   map[int64]int{},
		lastProbed: map[int64]time.Time{},
	}
	p.probePass(context.Background())
	if prov.called != 0 {
		t.Fatalf("healthy profile was probed %d times", prov.called)
	}
}
