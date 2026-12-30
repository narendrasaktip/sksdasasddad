package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// skillGapsBlock renders the miss backlog for the planner prompt: one line per
// skill, highest miss count first. Empty when nothing is missing, so a healthy
// platform adds nothing to the prompt. The skill names come from model tool
// arguments, so the caller frames them with a data envelope.
func (s *Server) skillGapsBlock(limit int) string {
	gaps, err := s.m.PG().SkillGaps(context.Background(), limit)
	if err != nil {
		log.Printf("[skills] gap query failed: %v", err)
		return ""
	}
	var b strings.Builder
	for _, g := range gaps {
		// A skill file already on disk is not a gap; skip it even if old miss rows
		// remain in skill_usage, so the planner stops re-creating existing skills.
		if s.skillDir != "" {
			if _, err := os.Stat(filepath.Join(s.skillDir, g.Skill, "SKILL.md")); err == nil {
				continue
			}
		}
		fmt.Fprintf(&b, "%s — %d miss(es), %d hit(s), agent %s\n", g.Skill, g.Misses, g.Hits, g.AgentKey)
	}
	return strings.TrimRight(b.String(), "\n")
}

// skillGaps reports skills the agent asked for but the platform did not
// provide, aggregated by skill, agent, and task category. The source is the
// existing skill_usage miss rows, so the backlog is evidence-backed rather than
// inferred. Read-only: it creates no skill and changes no prompt.
func (s *Server) skillGaps(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 500 {
			writeErr(w, 400, "limit must be an integer between 1 and 500")
			return
		}
		limit = n
	}
	gaps, err := s.m.PG().SkillGaps(r.Context(), limit)
	if err != nil {
		log.Printf("[skills] gap query failed: %v", err)
		writeErr(w, 500, "skill gap query failed")
		return
	}
	writeJSON(w, 200, map[string]any{"gaps": gaps, "count": len(gaps)})
}
