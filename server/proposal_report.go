package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// writeExtensionReport writes a human-reviewable proposal report for a skill
// or custom tool an agent created on this server. The report lives under the
// task's proposals/ dir (or data/proposals when no task context) and is the
// artifact the operator sends to a developer/AI before any manual git commit —
// agent-created files on the server are local only and never pushed.
func (s *Server) writeExtensionReport(ctx context.Context, kind, name, motivation, evidence, draft, testResult string) (string, error) {
	if s == nil || s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		return "", fmt.Errorf("server data dir unavailable")
	}
	ri := agent.RunInfoFrom(ctx)
	base := s.m.dir
	scope := "session"
	if ri.TaskID > 0 {
		base = filepath.Join(s.m.dir, "tasks", fmt.Sprintf("%d", ri.TaskID), "proposals")
		scope = fmt.Sprintf("task %d", ri.TaskID)
	} else if ri.SessionID != "" {
		base = filepath.Join(s.m.dir, "sessions", ri.SessionID, "proposals")
		scope = "session " + ri.SessionID
	} else {
		base = filepath.Join(s.m.dir, "proposals")
	}
	if err := os.MkdirAll(base, 0o775); err != nil {
		return "", err
	}
	now := time.Now().UTC()
	file := fmt.Sprintf("%s-%s-%s.md", now.Format("20060102-150405"), kind, name)
	report := fmt.Sprintf("# Proposal: %s (%s)\n\n- Generated: %s\n- Scope: %s\n- Origin: agent create on local server (not git-pushed)\n\n## Motivation\n\n%s\n\n## Evidence\n\n```\n%s\n```\n\n## Test result\n\n%s\n\n## Draft / created content\n\n````\n%s\n````\n",
		name, kind, now.Format(time.RFC3339), scope, strings.TrimSpace(motivation), strings.TrimSpace(evidence), strings.TrimSpace(testResult), draft)
	p := filepath.Join(base, file)
	if err := os.WriteFile(p, []byte(report), 0o644); err != nil {
		return "", err
	}
	return p, nil
}

func extensionDraft(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}
