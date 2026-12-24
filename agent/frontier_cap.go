package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// frontierCap bounds how many open intents the planner may accumulate. Below
// this cap the frontier is normal; at or above it the planner's job is to
// consolidate (kill duplicate/stale intents, wait for running work), not to
// queue more low-priority directions. Priority 8-10 finding/chain follow-ups
// stay accepted while saturated so a fresh finding is never blocked.
//
// Why: a live task accumulated 161 open intents against 25 workers in 11h —
// the planner produced ~2.3 intents per round while workers finished ~0.4,
// and most queued intents duplicated routes already covered or gate_constant-
// blocked. See ARTEX_FRONTIER_CAP to tune per deployment.
const (
	frontierCapDefault = 24
	frontierCapEnv     = "ARTEX_FRONTIER_CAP"
)

func frontierCap() int {
	raw := strings.TrimSpace(os.Getenv(frontierCapEnv))
	if n, err := strconv.Atoi(raw); err == nil && n >= 2 && n <= 500 {
		return n
	}
	return frontierCapDefault
}

// checkFrontierCapacity rejects a new low-priority intent while the open
// frontier is saturated. A DB read error fails open (the old behaviour).
func (t *ToolSet) checkFrontierCapacity(priority int) error {
	if priority >= 8 || t.ts == nil {
		return nil
	}
	open, err := t.ts.CountOpenIntents()
	if err != nil {
		return nil
	}
	limit := frontierCap()
	if open < limit {
		return nil
	}
	return fmt.Errorf("frontier saturated: %d open intents already queued (cap %d, ARTEX_FRONTIER_CAP); do not add another low-priority direction this round — consolidate instead (kill_work duplicate/stale intents, cite existing open intents, wait for running work); only priority 8-10 finding/chain follow-ups are accepted while saturated", open, limit)
}
