package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
)

// fillProfileBreakerHealth decorates profile DTOs with the live circuit-breaker
// state so a human can tell apart:
//   - ok        active / healthy
//   - degraded  recent failures, still usable
//   - tripped   auto-disabled by the breaker (cooldown, e.g. repeated timeouts)
//   - disabled  manually switched off
func fillProfileBreakerHealth(dtos []LLMProfileDTO, profiles []*db.LLMProfile, reg *llmpool.Registry, now time.Time) {
	byID := make(map[int64]*LLMProfileDTO, len(dtos))
	for i := range dtos {
		id, err := parseIDString(dtos[i].ID)
		if err == nil {
			byID[id] = &dtos[i]
		}
	}
	var snapshot map[int64]llmpool.State
	if reg != nil {
		snapshot = reg.Snapshot()
	}
	for _, p := range profiles {
		dto := byID[p.ID]
		if dto == nil {
			continue
		}
		if p.Disabled {
			dto.BreakerState = "disabled"
			dto.BreakerCooldownSecs = 0
			continue
		}
		st, ok := snapshot[p.ID]
		if !ok {
			dto.BreakerState = "ok"
			continue
		}
		dto.BreakerFails = st.Fails
		dto.BreakerTrips = st.Trips
		dto.BreakerLastError = condenseBreakerError(st.LastError)
		if st.Permanent {
			dto.BreakerState = "tripped"
			dto.BreakerPermanent = true
			dto.BreakerCooldownSecs = 0
			continue
		}
		if st.Open() {
			dto.BreakerState = "tripped"
			if secs := int(st.OpenUntil.Sub(now).Seconds()) + 1; secs > 0 {
				dto.BreakerCooldownSecs = secs
			}
			dto.BreakerTimeout = isTimeoutErrorText(st.LastError)
		} else if st.Fails > 0 {
			dto.BreakerState = "degraded"
		} else {
			dto.BreakerState = "ok"
		}
	}
}

func condenseBreakerError(msg string) string {
	msg = strings.TrimSpace(strings.ReplaceAll(msg, "\n", " "))
	if len(msg) > 200 {
		msg = msg[:200] + "…"
	}
	return msg
}

func isTimeoutErrorText(msg string) bool {
	s := strings.ToLower(msg)
	for _, marker := range []string{"timeout", "timed out", "deadline exceeded", "i/o timeout", "context deadline"} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

func parseIDString(raw string) (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
}
