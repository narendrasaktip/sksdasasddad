package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
)

func TestFillProfileBreakerHealth(t *testing.T) {
	now := time.Now()
	reg := llmpool.NewRegistry(nil, nil)
	reg.Restore(1, llmpool.State{Trips: 2, OpenUntil: now.Add(90 * time.Second), LastError: "Post https://x: context deadline exceeded"})
	reg.Restore(2, llmpool.State{Fails: 1, LastError: "status 502"})
	profiles := []*db.LLMProfile{
		{ID: 1, Name: "auto-off"},
		{ID: 2, Name: "degraded"},
		{ID: 3, Name: "healthy"},
		{ID: 4, Name: "manual-off", Disabled: true},
	}
	dtos := make([]LLMProfileDTO, 0, len(profiles))
	for _, p := range profiles {
		dtos = append(dtos, LLMProfileDTO{ID: i64s(p.ID), Name: p.Name, Disabled: p.Disabled})
	}
	fillProfileBreakerHealth(dtos, profiles, reg, now)
	if dtos[0].BreakerState != "tripped" || !dtos[0].BreakerTimeout || dtos[0].BreakerCooldownSecs <= 0 {
		t.Fatalf("auto-disabled profile: %+v", dtos[0])
	}
	if dtos[1].BreakerState != "degraded" {
		t.Fatalf("degraded profile: %+v", dtos[1])
	}
	if dtos[2].BreakerState != "ok" {
		t.Fatalf("healthy profile: %+v", dtos[2])
	}
	if dtos[3].BreakerState != "disabled" {
		t.Fatalf("manual disabled profile: %+v", dtos[3])
	}
}
