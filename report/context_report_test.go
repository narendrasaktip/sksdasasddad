package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFullMarkdownIncludesExplorationContext(t *testing.T) {
	nodes := []*db.Node{
		{ID: 1, Kind: db.KindFact, State: db.StateOrigin, Payload: []byte(`{"summary":"Start task","goal":"find bugs","description":"target A"}`)},
		{ID: 2, Kind: db.KindGoal, State: "open", Payload: []byte(`{"text":"Goal A","vulnclass":"sqli"}`)},
		{ID: 3, Kind: db.KindIntent, State: "done", Payload: []byte(`{"summary":"Test login","lane":"recon"}`)},
		{ID: 4, Kind: db.KindFact, State: "confirmed", Payload: []byte(`{"summary":"Login found","outcome":"verified","confidence":"observed","source":"tool_output","evidence":"curl output"}`)},
		{ID: 5, Kind: db.KindHint, State: "open", Origin: "human", Payload: []byte(`{"text":"Focus on admin"}`)},
		{ID: 6, Kind: db.KindDigest, State: db.StateDigestActive, Payload: []byte(`{"body":"Old work compressed","member_ids":[7,8]}`)},
	}
	md := FullMarkdown(Input{Title: "t", Goal: "goal", GeneratedAt: time.Unix(0, 0), Nodes: nodes})
	for _, want := range []string{
		"## Task Context (Exploration Graph)",
		"### Start",
		"Start task",
		"### Goals",
		"Goal A — class: sqli",
		"### Intents",
		"Test login — lane: recon",
		"### Facts",
		"Login found — outcome: verified — confidence: observed — source: tool_output",
		"curl output",
		"## Findings",
		"## Hints",
		"Focus on admin — origin: human",
		"## Digests",
		"Old work compressed (2 members)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in report:\n%s", want, md)
		}
	}
	findingReport := Markdown(Input{Title: "t", Goal: "goal", GeneratedAt: time.Unix(0, 0), Nodes: nodes})
	if strings.Contains(findingReport, "Task Context") {
		t.Fatalf("findings-only report must not include exploration context:\n%s", findingReport)
	}
}
