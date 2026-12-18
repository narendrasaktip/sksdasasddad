package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/knowledge"
)

// SetKnowledgeStore wires the knowledge-base service so search_knowledge /
// list_knowledge_categories are active. nil = the tools report "not enabled".
func (t *ToolSet) SetKnowledgeStore(kb *knowledge.Service) { t.kb = kb }

// search_knowledge — semantic (or keyword-fallback) retrieval over the two-layer
// knowledge base: global common knowledge + this task's uploaded background.
func (t *ToolSet) searchKnowledge() actool.CoreTool {
	return readTool("search_knowledge",
		"Search the knowledge base: global shared knowledge (vuln library/techniques/methodology) plus this task's own uploaded material (scoring rules, authorization scope, targets, checklist). Describe what you need in natural language; returns the most relevant passages. Search it proactively to guide method choice and acceptance criteria.",
		obj(map[string]any{
			"query": str("what to search for, natural language"),
			"top_k": intp("how many hits, default 5"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
				TopK  int    `json:"top_k"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Query) == "" {
				return actool.Errorf("query must not be empty"), nil
			}
			if t.kb == nil {
				return actool.Text("knowledge base is not enabled"), nil
			}
			if a.TopK <= 0 {
				a.TopK = 5
			}
			hits, mode, err := t.kb.SearchAndLog(ctx, a.Query, t.taskID, a.TopK, t.worker)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("search failed: %v", err)), nil
			}
			if len(hits) == 0 {
				return actool.Text("no relevant knowledge found"), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "mode: %s, %d hit(s):\n", mode, len(hits))
			for i, h := range hits {
				scope := "global"
				if h.Scope == "task" {
					scope = "task"
				}
				fmt.Fprintf(&b, "\n--- hit %d (score %.0f%%, %s) ---\n[%s] %s\n%s\n",
					i+1, h.Score*100, scope, h.Category, h.Title, strings.TrimSpace(h.Content))
			}
			return actool.Text(b.String()), nil
		})
}

// list_knowledge_categories — enumerate categories so the agent can browse before
// a targeted search_knowledge call.
func (t *ToolSet) listKnowledgeCategories() actool.CoreTool {
	return readTool("list_knowledge_categories",
		"List the knowledge-base categories (global + this task). Browse the categories, then use search_knowledge for a targeted lookup.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.kb == nil {
				return actool.Text("knowledge base is not enabled"), nil
			}
			cats, err := t.kb.Categories(t.taskID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("read failed: %v", err)), nil
			}
			if len(cats) == 0 {
				return actool.Text("no knowledge categories yet"), nil
			}
			return actool.Text("knowledge categories:\n- " + strings.Join(cats, "\n- ")), nil
		})
}
