package guard

import "testing"

func TestRestrictAllowlistKeepsInternalBookkeepingTools(t *testing.T) {
	for _, tool := range []string{
		"Skill", "record_fact", "record_coverage", "finish_work",
		"wait_for_lease", "ask_operator", "sleep", "upsert_hypothesis",
		"list_findings", "get_worker_output", "traffic_search",
	} {
		if !isReadOnlyTool(tool) {
			t.Errorf("%s must stay usable under a restrict verdict", tool)
		}
	}
	for _, tool := range []string{"Bash", "RawHTTP", "Write", "Edit", "traffic_replay"} {
		if isReadOnlyTool(tool) {
			t.Errorf("%s must remain blocked under a restrict verdict", tool)
		}
	}
}

func TestOptionalToolNamesSkippedFromUntrustedResultScan(t *testing.T) {
	if !untrustedResultScanSkipped["Skill"] || !untrustedResultScanSkipped["record_fact"] {
		t.Fatal("internal tools must not re-taint the task from their own results")
	}
	if untrustedResultScanSkipped["Bash"] || untrustedResultScanSkipped["RawHTTP"] {
		t.Fatal("external tools must still be scanned for injected content")
	}
}
