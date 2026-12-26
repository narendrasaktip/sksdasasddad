package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestTargetResponseTriageBlockInPrompts(t *testing.T) {
	for name, build := range map[string]func() string{
		"worker":  func() string { return workerSystem("127.0.0.1:8788", "", "/data", "/data/tasks/1/i1") },
		"planner": func() string { return plannerSystem("goal", "/data", "/work") },
		"chat":    func() string { return chatSystem("pentest", "/data", "/work") },
	} {
		got := build()
		for _, want := range []string{
			"[Target response triage",
			"403/429 is a verdict",
			"List vs detail parity",
			"Proof is read-back",
			"Mid-task drift",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("%s prompt missing triage text %q", name, want)
			}
		}
	}
}

func TestFindingFingerprintHostKeyIgnoresAssetRow(t *testing.T) {
	a := db.RecordFindingInput{
		VulnClass: "business-logic",
		Name:      "Quantity tampering on Steam Wallet order",
		Summary:   "POST https://api.target.test/v3/user/invoice accepts attacker jumlah, billed single unit",
		AssetIDs:  []int64{936, 937},
	}
	b := db.RecordFindingInput{
		VulnClass: "business-logic",
		Name:      "Quantity tampering again",
		Summary:   "POST https://api.target.test/v3/user/invoice with jumlah=10, captured traffic proof",
		AssetIDs:  []int64{1082},
	}
	fpa, fpb := FindingFingerprint(a), FindingFingerprint(b)
	if fpa == "" || fpa != fpb {
		t.Fatalf("same host+class+endpoint via different asset rows must share a fingerprint: %q vs %q", fpa, fpb)
	}
}
