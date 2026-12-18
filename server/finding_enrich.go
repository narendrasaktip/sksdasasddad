package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// enrichmentDTO is the wire shape for a finding's structured enrichment.
type enrichmentDTO struct {
	NodeID       int64           `json:"node_id,string"`
	Name         string          `json:"name"`
	Target       string          `json:"target"`
	Module       string          `json:"module"`
	Severity     string          `json:"severity"`
	Status       string          `json:"status"`
	CVSSScore    float64         `json:"cvss_score"`
	CVSSVector   string          `json:"cvss_vector"`
	CVSSMetrics  json.RawMessage `json:"cvss_metrics"`
	Description  json.RawMessage `json:"description"`
	TestProcess  json.RawMessage `json:"test_process"`
	RiskAnalysis json.RawMessage `json:"risk_analysis"`
	Remediation  json.RawMessage `json:"remediation"`
	Source       string          `json:"source"`
	UpdatedAt    string          `json:"updated_at,omitempty"`
}

func dtoFromEnrichment(e *db.FindingEnrichment) *enrichmentDTO {
	if e == nil {
		return nil
	}
	d := &enrichmentDTO{
		NodeID: e.NodeID, Name: e.Name, Target: e.Target, Module: e.Module,
		Severity: e.Severity, Status: e.Status, CVSSScore: e.CVSSScore, CVSSVector: e.CVSSVector,
		CVSSMetrics: e.CVSSMetrics, Description: e.Description, TestProcess: e.TestProcess,
		RiskAnalysis: e.RiskAnalysis, Remediation: e.Remediation, Source: e.Source,
	}
	if !e.UpdatedAt.IsZero() {
		d.UpdatedAt = e.UpdatedAt.UTC().Format(time.RFC3339)
	}
	return d
}

// findingNodeFor resolves a path finding id (standalone findings.id) to its
// exploration node id, which is the enrichment key.
func (s *Server) findingNodeFor(r *http.Request) (int64, int64, error) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		return 0, 0, errMessage("bad finding id")
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		return 0, 0, err
	}
	if f == nil || f.NodeID == nil {
		return 0, 0, errMessage("finding not found")
	}
	return id, *f.NodeID, nil
}

type errMessage string

func (e errMessage) Error() string { return string(e) }

// GET /api/exploration/findings/{id}/enrichment
func (s *Server) getFindingEnrichment(w http.ResponseWriter, r *http.Request) {
	_, nodeID, err := s.findingNodeFor(r)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	e, err := s.m.pg.GetFindingEnrichment(nodeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"enrichment": dtoFromEnrichment(e)})
}

const enrichmentSystem = "You are a senior penetration-testing report writer. Turn a raw finding record into precise, client-grade structured data. Output STRICT JSON only, no markdown fences, no prose outside the JSON. Never invent evidence; stay grounded in the supplied summary/evidence."

const enrichmentUserFormat = `Rewrite the finding below into structured enrichment. Requirements:
- title: concise professional vulnerability name (10-26 words).
- target: affected host or URL extracted from the summary/evidence; "" when unknown.
- module: affected feature area (short).
- description: 1-2 sentences on what the bug is and where it originates.
- risk_analysis: 2-4 specific consequence bullets for THIS target (who can do what, what data/permission they gain).
- remediation: 2-4 concrete, actionable fixes.
- CVSS 3.1: cvss_score (number), cvss_vector (e.g. "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), cvss_metrics (the eight metric values).
- test_process: return [] always (reproduction comes from the platform's own evidence).
- Output STRICT JSON: {"title":"...","target":"...","description":["..."],"module":"...","test_process":[],"risk_analysis":["..."],"remediation":["..."],"cvss_score":0,"cvss_vector":"...","cvss_metrics":{...}}

Vulnerability class: %s
Severity: %s
Name: %s
Summary:
%s
Evidence/PoC:
%s
`

type enrichmentOut struct {
	Title        string            `json:"title"`
	Target       string            `json:"target"`
	Description  []string          `json:"description"`
	Module       string            `json:"module"`
	TestProcess  []json.RawMessage `json:"test_process"`
	RiskAnalysis []string          `json:"risk_analysis"`
	Remediation  []string          `json:"remediation"`
	CVSSScore    float64           `json:"cvss_score"`
	CVSSVector   string            `json:"cvss_vector"`
	CVSSMetrics  map[string]string `json:"cvss_metrics"`
}

// POST /api/exploration/findings/{id}/enrich — run AI enrichment, persist, return it.
func (s *Server) enrichFinding(w http.ResponseWriter, r *http.Request) {
	_, nodeID, err := s.findingNodeFor(r)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	// GetFinding returns the row by standalone id; find it again via the node id
	// to keep the helper signatures minimal.
	var f *db.DBFinding
	if id, ok := pathInt(r, "id"); ok {
		if ff, e := s.m.pg.GetFinding(id); e == nil && ff != nil {
			f = ff
		}
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	prov, _, err := s.judgeProvider(0)
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	prompt := fmt.Sprintf(enrichmentUserFormat, nzStr(f.VulnClass, "-"), nzStr(f.Severity, "-"), nzStr(f.Name, "-"), nzStr(f.Summary, "-"), nzStr(f.Evidence, "-"))
	text, err := streamCollectText(ctx, prov, enrichmentSystem, prompt, 4096)
	if err != nil {
		writeErr(w, 502, "enrichment model call failed: "+err.Error())
		return
	}
	text = cleanJSONObject(text)
	var out enrichmentOut
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		writeErr(w, 502, "enrichment model returned unparseable JSON: "+err.Error())
		return
	}
	raw := func(v any, def string) json.RawMessage {
		b, e := json.Marshal(v)
		if e != nil || string(b) == "null" {
			return json.RawMessage(def)
		}
		return b
	}
	e := &db.FindingEnrichment{
		NodeID:       nodeID,
		Name:         out.Title,
		Target:       out.Target,
		Module:       out.Module,
		Severity:     f.Severity,
		Status:       "open",
		CVSSScore:    out.CVSSScore,
		CVSSVector:   out.CVSSVector,
		CVSSMetrics:  raw(out.CVSSMetrics, "{}"),
		Description:  raw(out.Description, "[]"),
		TestProcess:  raw(out.TestProcess, "[]"),
		RiskAnalysis: raw(out.RiskAnalysis, "[]"),
		Remediation:  raw(out.Remediation, "[]"),
		Source:       "ai",
	}
	if err := s.m.pg.UpsertFindingEnrichment(e); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	stored, _ := s.m.pg.GetFindingEnrichment(nodeID)
	if stored == nil {
		stored = e
	}
	writeJSON(w, 200, map[string]any{"enrichment": dtoFromEnrichment(stored)})
}

func nzStr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// cleanJSONObject strips markdown fences / surrounding prose from an LLM reply.
func cleanJSONObject(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "{"); i >= 0 {
		if j := strings.LastIndex(s, "}"); j > i {
			return s[i : j+1]
		}
	}
	return s
}

// PUT /api/exploration/findings/{id}/enrichment — patch human-editable fields.
func (s *Server) updateFindingEnrichment(w http.ResponseWriter, r *http.Request) {
	_, nodeID, err := s.findingNodeFor(r)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	var b struct {
		Name, Target, Severity, Status string
	}
	if err := decode(w, r, &b); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.m.pg.UpdateFindingEnrichmentFields(nodeID, b.Name, b.Target, b.Severity, b.Status); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	e, _ := s.m.pg.GetFindingEnrichment(nodeID)
	writeJSON(w, 200, map[string]any{"enrichment": dtoFromEnrichment(e)})
}
