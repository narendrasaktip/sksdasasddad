package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

var proposalNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// proposeExtension records a skill/tool proposal for operator review instead of
// creating an active skill or custom tool from an agent run. Output is a
// markdown report in the task's proposals/ directory plus a proposal fact in
// the exploration graph; nothing becomes active until a human/developer
// reviews and merges it.
func (t *ToolSet) proposeExtension() actool.CoreTool {
	return t.writeExpTool("propose_extension",
		"Record a proposal for a NEW skill or tool the engagement needs but the platform/task lacks. Report-only: does NOT create an active skill or custom tool — an operator reviews the report and a developer implements/merges it. Use this instead of create_skill/create_custom_tool when a missing procedure or tool keeps repeating.",
		obj(map[string]any{
			"kind":        map[string]any{"type": "string", "enum": []string{"skill", "tool"}, "description": "what is proposed"},
			"name":        str("proposed skill/tool name (lowercase letters/digits/hyphen/underscore, starts with letter/digit)"),
			"motivation":  str("why existing skills/tools cannot cover this; what repeated need/miss triggered it"),
			"evidence":    str("concrete evidence: commands/output/error, skill-miss count, target behaviour that justified it"),
			"draft":       str("full draft content: SKILL.md text for kind=skill, or tool spec (kind, description, schema, exec) for kind=tool"),
			"test_result": str("what you already tested; what remains unverified (be explicit; do not claim a test you did not run)"),
			"agents":      str("optional: proposed default agent bindings, e.g. worker,planner,pentest"),
		}, "kind", "name", "motivation", "evidence", "draft"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind       string `json:"kind"`
				Name       string `json:"name"`
				Motivation string `json:"motivation"`
				Evidence   string `json:"evidence"`
				Draft      string `json:"draft"`
				TestResult string `json:"test_result"`
				Agents     string `json:"agents"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid proposal input: " + err.Error()), nil
			}
			a.Kind = strings.ToLower(strings.TrimSpace(a.Kind))
			a.Name = strings.ToLower(strings.TrimSpace(a.Name))
			if a.Kind != "skill" && a.Kind != "tool" {
				return actool.Errorf("kind must be skill or tool"), nil
			}
			if !proposalNameRe.MatchString(a.Name) {
				return actool.Errorf("name must match ^[a-z0-9][a-z0-9_-]{0,63}$"), nil
			}
			if strings.TrimSpace(a.Motivation) == "" || strings.TrimSpace(a.Evidence) == "" || strings.TrimSpace(a.Draft) == "" {
				return actool.Errorf("motivation, evidence and draft are required — a proposal without evidence/draft cannot be developed"), nil
			}
			now := time.Now().UTC()
			file := fmt.Sprintf("%s-%s-%s.md", now.Format("20060102-150405"), a.Kind, a.Name)
			report := fmt.Sprintf("# Proposal: %s (%s)\n\n- Generated: %s\n- Task: %d\n- Worker: %s\n- Proposed agents: %s\n\n## Motivation\n\n%s\n\n## Evidence\n\n```\n%s\n```\n\n## Test result\n\n%s\n\n## Draft\n\n````\n%s\n````\n",
				a.Name, a.Kind, now.Format(time.RFC3339), t.taskID, t.worker, strings.TrimSpace(a.Agents), a.Motivation, strings.TrimSpace(a.Evidence), strings.TrimSpace(a.TestResult), a.Draft)
			path := ""
			if t.workBase != "" {
				dir := filepath.Join(t.workBase, "tasks", strconv.FormatInt(t.taskID, 10), "proposals")
				if err := os.MkdirAll(dir, 0o775); err == nil {
					p := filepath.Join(dir, file)
					if err := os.WriteFile(p, []byte(report), 0o644); err == nil {
						path = p
					}
				}
			}
			factID := int64(0)
			if t.ts != nil {
				payload := map[string]any{
					"subtype":     "proposal",
					"proposal":    a.Kind,
					"name":        a.Name,
					"motivation":  a.Motivation,
					"evidence":    a.Evidence,
					"draft":       a.Draft,
					"test_result": a.TestResult,
					"report_path": path,
					"note":        "report-only proposal; no active skill/tool created — operator review + developer merge required",
				}
				if id, err := t.ts.AddNode(db.KindFact, payload, 0, "confirmed", t.worker, nil); err == nil {
					factID = id
					if iid := t.runningIntent(); iid > 0 {
						_ = t.ts.Link(iid, db.RelYields, id)
					}
				}
			}
			if path == "" && factID == 0 {
				return actool.Errorf("proposal could not be saved (no workspace and no exploration store)"), nil
			}
			out := map[string]any{"proposal": a.Name, "kind": a.Kind, "report_path": path, "fact_id": factID,
				"status": "report_only — no active skill/tool created; operator reviews before development"}
			b, _ := json.Marshal(out)
			return actool.Text("proposal recorded (report-only)\n" + string(b)), nil
		})
}
