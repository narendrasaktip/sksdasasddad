// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// Nodes carries the task's full exploration context (origin/start, goals,
	// intents, facts, hints, digests) so the report is a complete handoff
	// document, not only a vulnerability list. Findings stay in Findings.
	Nodes    []*db.Node
	Coverage *db.CoverageLedger // nil when the task's coverage feature is off

	// Quality carries the standalone findings-row data (poe level, verification
	// state, the two attestations, both evidence versions and the reporter-written
	// body) keyed by finding node id, from the report's single quality lookup. The
	// exploration node payload has none of it; without this map every finding would
	// render as an unqualified claim.
	//
	// Three states, deliberately distinct: an empty but non-nil map means the task
	// has no standalone rows (nothing was assessed); a nil map means the lookup
	// failed, which says nothing about the findings themselves; an entry means the
	// row exists. Collapsing failure into absence would turn a database error into a
	// statement about the finding.
	Quality map[int64]db.FindingQuality
}

// reportMaxGaps caps the coverage gap list of the report; the rest is counted.
const reportMaxGaps = 200

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	Q         Quality // proof-strength fields grafted from the standalone row
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

const reportContextTextMax = 1600

func reportPayload(n *db.Node) map[string]any {
	var p map[string]any
	if len(n.Payload) > 0 {
		_ = json.Unmarshal(n.Payload, &p)
	}
	return p
}

func reportPayloadString(p map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := p[key]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func reportClip(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := truncateUTF8Bytes(s, maxBytes)
	return strings.TrimRight(cut, " \n\t") + "\n… (truncated)"
}

func reportFenced(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	fence := "```"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	return fence + "\n" + s + "\n" + fence
}

func reportNodesByKind(nodes []*db.Node, kind string) []*db.Node {
	out := make([]*db.Node, 0)
	for _, n := range nodes {
		if n != nil && n.Kind == kind {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func reportOriginNodes(nodes []*db.Node) []*db.Node {
	out := make([]*db.Node, 0)
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if n.Kind == db.KindBegin || (n.Kind == db.KindFact && n.State == db.StateOrigin) {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func reportNodeLine(b *strings.Builder, n *db.Node, text string, extra string) {
	if strings.TrimSpace(text) == "" {
		text = "(empty)"
	}
	fmt.Fprintf(b, "- **#%d [%s]** %s%s\n", n.ID, nz(n.State, "unknown"), text, extra)
}

func renderExplorationContext(b *strings.Builder, nodes []*db.Node) {
	if len(nodes) == 0 {
		return
	}
	starts := reportOriginNodes(nodes)
	goals := reportNodesByKind(nodes, db.KindGoal)
	intents := reportNodesByKind(nodes, db.KindIntent)
	facts := make([]*db.Node, 0)
	for _, n := range reportNodesByKind(nodes, db.KindFact) {
		if n.State != db.StateOrigin {
			facts = append(facts, n)
		}
	}
	b.WriteString("## Task Context (Exploration Graph)\n\n")
	if len(starts) > 0 {
		b.WriteString("### Start\n\n")
		for _, n := range starts {
			p := reportPayload(n)
			reportNodeLine(b, n, reportPayloadString(p, "summary", "description", "text"), "")
			if g := reportPayloadString(p, "goal"); g != "" {
				fmt.Fprintf(b, "  - Goal: %s\n", reportClip(g, reportContextTextMax))
			}
		}
		b.WriteString("\n")
	}
	if len(goals) > 0 {
		b.WriteString("### Goals\n\n")
		for _, n := range goals {
			p := reportPayload(n)
			text := reportPayloadString(p, "text", "summary")
			extra := ""
			if vc := reportPayloadString(p, "vulnclass"); vc != "" {
				extra = " — class: " + vc
			}
			reportNodeLine(b, n, text, extra)
		}
		b.WriteString("\n")
	}
	if len(intents) > 0 {
		b.WriteString("### Intents\n\n")
		for _, n := range intents {
			p := reportPayload(n)
			extra := ""
			if lane := reportPayloadString(p, "lane"); lane != "" {
				extra += " — lane: " + lane
			}
			if n.BlockedReason != "" {
				extra += " — blocked: " + reportClip(n.BlockedReason, 300)
			}
			if n.DeleteReason != "" {
				extra += " — deleted: " + reportClip(n.DeleteReason, 300)
			}
			reportNodeLine(b, n, reportPayloadString(p, "summary", "text"), extra)
		}
		b.WriteString("\n")
	}
	if len(facts) > 0 {
		b.WriteString("### Facts\n\n")
		for _, n := range facts {
			p := reportPayload(n)
			meta := ""
			for _, key := range []string{"outcome", "confidence", "source"} {
				if v := reportPayloadString(p, key); v != "" {
					meta += " — " + key + ": " + v
				}
			}
			reportNodeLine(b, n, reportPayloadString(p, "summary", "text"), meta)
			if c := reportPayloadString(p, "checkpoint"); c != "" {
				fmt.Fprintf(b, "  - Checkpoint: %s\n", reportClip(c, reportContextTextMax))
			}
			if r := reportPayloadString(p, "revisit_condition"); r != "" {
				fmt.Fprintf(b, "  - Revisit condition: %s\n", reportClip(r, reportContextTextMax))
			}
			if ev := reportPayloadString(p, "evidence"); ev != "" {
				fmt.Fprintf(b, "  - Evidence:\n\n%s\n\n", reportFenced(reportClip(ev, reportContextTextMax)))
			}
		}
		b.WriteString("\n")
	}
	// Findings are rendered by the existing Findings section immediately after; hints
	// and digests follow it below so the report keeps the requested order.
}

func renderHintsAndDigests(b *strings.Builder, nodes []*db.Node) {
	hints := reportNodesByKind(nodes, db.KindHint)
	digests := reportNodesByKind(nodes, db.KindDigest)
	if len(hints) > 0 {
		b.WriteString("## Hints\n\n")
		for _, n := range hints {
			p := reportPayload(n)
			extra := ""
			if n.Origin != "" {
				extra = " — origin: " + n.Origin
			}
			reportNodeLine(b, n, reportPayloadString(p, "text", "summary"), extra)
		}
		b.WriteString("\n")
	}
	if len(digests) > 0 {
		b.WriteString("## Digests\n\n")
		for _, n := range digests {
			p := reportPayload(n)
			extra := ""
			if members, ok := p["member_ids"].([]any); ok && len(members) > 0 {
				extra = fmt.Sprintf(" (%d members)", len(members))
			}
			reportNodeLine(b, n, reportPayloadString(p, "body", "summary"), extra)
		}
		b.WriteString("\n")
	}
}

// Markdown renders the findings deliverable report (summary + findings + coverage).
func Markdown(in Input) string {
	return markdown(in, false)
}

// FullMarkdown renders the complete handoff report: exploration context (start,
// goals, intents, facts, findings, hints, digests) plus coverage.
func FullMarkdown(in Input) string {
	return markdown(in, true)
}

func markdown(in Input, full bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Unnamed task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(in.Findings))
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	if full {
		renderExplorationContext(&b, in.Nodes)
	}

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No vulnerabilities confirmed this time._\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			v := parseFinding(n)
			v.Q = qualityFromRows(n.ID, in.Quality)
			fs = append(fs, v)
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			b.WriteString(qualityBullets(f.Q, true)) // honest proof strength, including its gaps
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n```\n%s\n```\n\n", f.PoC)
			}
			b.WriteString(qualityNarrative(f.Q)) // why it holds / what failed, only when written
			// The same warning, from the same helper, that the findings export prints: a
			// report written against older evidence is stale on both surfaces or on neither.
			b.WriteString(staleReportNotice(f.Q.ReportStale()))
			b.WriteString(detailedReport(f.Q.Report, "**Detailed report:**"))
		}
	}

	if full {
		renderHintsAndDigests(&b, in.Nodes)
	}

	if c := in.Coverage; c != nil {
		fmt.Fprintf(&b, "## Coverage gaps\n\n")
		if c.Completeness != nil {
			fmt.Fprintf(&b, "- **Completeness**: %s. %s\n", c.Completeness.State, c.Completeness.Caveat)
		}
		fmt.Fprintf(&b, "- Ledger entries: %d, open gaps: %d\n", len(c.Entries), len(c.Gaps))
		for i, g := range c.Gaps {
			if i == reportMaxGaps {
				fmt.Fprintf(&b, "- and %d more (see the coverage API)\n", len(c.Gaps)-reportMaxGaps)
				break
			}
			fmt.Fprintf(&b, "- %s\n", g)
		}
		b.WriteString("\n")
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
