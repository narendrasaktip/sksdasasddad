package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const goodPocScript = `#!/usr/bin/env bash
if [ "$1" = "control" ]; then
  echo "legitimate request, no effect"
  exit 1
fi
echo "security effect observed"
echo "POC-CONFIRMED"
`

const markerAlwaysPocScript = `#!/usr/bin/env bash
echo "POC-CONFIRMED"
exit 0
`

const plainFailsPocScript = `#!/usr/bin/env bash
echo "nothing happened"
exit 1
`

func TestPocMarkerLineMatch(t *testing.T) {
	if !hasPocMarker("effect\nPOC-CONFIRMED\n") {
		t.Fatal("marker on its own line not detected")
	}
	if !hasPocMarker("  POC-CONFIRMED extra\n") {
		t.Fatal("marker with trailing text not detected")
	}
	if hasPocMarker("POC-CONFIRMEDX\n") {
		t.Fatal("word continuing past the marker must not count")
	}
	if hasPocMarker("no marker here\n") {
		t.Fatal("absent marker reported present")
	}
}

func TestPocGateMechanicalVerdicts(t *testing.T) {
	ctx := context.Background()
	if res := runFindingPocGate(ctx, goodPocScript); res.Status != "proven" {
		t.Fatalf("good script: status=%q note=%q", res.Status, res.Note)
	}
	if res := runFindingPocGate(ctx, markerAlwaysPocScript); res.Status == "proven" {
		t.Fatalf("unconditional marker must fail the control run: note=%q", res.Note)
	} else if !strings.Contains(res.Note, "control run also printed") {
		t.Fatalf("unexpected reason: %q", res.Note)
	}
	if res := runFindingPocGate(ctx, plainFailsPocScript); res.Status == "proven" {
		t.Fatalf("script without effect must be unproven: note=%q", res.Note)
	} else if !strings.Contains(res.Note, "plain run did not confirm") {
		t.Fatalf("unexpected reason: %q", res.Note)
	}
	if res := runFindingPocGate(ctx, "   "); res.Status == "proven" {
		t.Fatal("empty script must be unproven")
	}
}

func pocExtra(t *testing.T, script string) string {
	t.Helper()
	raw, err := json.Marshal(script)
	if err != nil {
		t.Fatal(err)
	}
	return `,"poc_script":` + string(raw)
}

func TestUpdateReportPocGateProvesAndStores(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	msg, isErr := updateReport(t, s, f.NodeID, pocExtra(t, goodPocScript))
	if isErr {
		t.Fatalf("update_finding_report failed: %s", msg)
	}
	if !strings.Contains(msg, "verification: verified - mechanical PoC gate passed") {
		t.Fatalf("unexpected message: %s", msg)
	}
	status, _, _, report := storedVerification(t, s, f.FindingID)
	if status != "verified" || report == "" {
		t.Fatalf("stored verification=%q report=%q", status, report)
	}
	var pocStatus, pocNote string
	if err := s.m.pg.QueryRow(`SELECT poc_status, poc_note FROM findings WHERE id=$1`, f.FindingID).Scan(&pocStatus, &pocNote); err != nil {
		t.Fatal(err)
	}
	if pocStatus != "proven" {
		t.Fatalf("stored poc_status=%q note=%q", pocStatus, pocNote)
	}
}

func TestUpdateReportPocGateAttemptsCapped(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	for i := 0; i < pocMaxAttempts; i++ {
		msg, isErr := updateReport(t, s, f.NodeID, pocExtra(t, markerAlwaysPocScript))
		if isErr || !strings.Contains(msg, "verification: unverified - PoC gate failed") {
			t.Fatalf("attempt %d: err=%v %s", i+1, isErr, msg)
		}
	}
	msg, isErr := updateReport(t, s, f.NodeID, pocExtra(t, goodPocScript))
	if !isErr || !strings.Contains(msg, "poc gate attempts exhausted") {
		t.Fatalf("third attempt not refused: err=%v %s", isErr, msg)
	}
	// Finalizing without a script still succeeds.
	msg, isErr = updateReport(t, s, f.NodeID, "")
	if isErr {
		t.Fatalf("finalize without poc_script failed: %s", msg)
	}
}

func TestUpdateReportPocGateFailureOverridesQuotes(t *testing.T) {
	// S1 quotes alone would mark the finding verified; the failed mechanical gate
	// must downgrade it.
	s, f, _ := verificationFixture(t, "proof")
	extra := `,"poe_level":3,"evidence_quotes":["x7"]` + pocExtra(t, markerAlwaysPocScript)
	msg, isErr := updateReport(t, s, f.NodeID, extra)
	if isErr {
		t.Fatalf("update_finding_report failed: %s", msg)
	}
	if !strings.Contains(msg, "verification: unverified - PoC gate failed") {
		t.Fatalf("unexpected message: %s", msg)
	}
	status, _, _, _ := storedVerification(t, s, f.FindingID)
	if status != "unverified" {
		t.Fatalf("stored verification=%q, want unverified", status)
	}
	var pocStatus string
	if err := s.m.pg.QueryRow(`SELECT poc_status FROM findings WHERE id=$1`, f.FindingID).Scan(&pocStatus); err != nil {
		t.Fatal(err)
	}
	if pocStatus != "unproven" {
		t.Fatalf("stored poc_status=%q, want unproven", pocStatus)
	}
}
