package intercept

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildReviewInputCapturesReferencedScript(t *testing.T) {
	dir := t.TempDir()
	body := "#!/bin/sh\necho hello\n"
	if err := os.WriteFile(filepath.Join(dir, "pay.sh"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx := WithReviewWorkingDirectory(t.Context(), dir)
	args, _ := json.Marshal(map[string]string{"command": "sudo bash ./pay.sh"})
	in, err := BuildReviewInput(ctx, "Bash", args)
	if err != nil {
		t.Fatal(err)
	}
	if in.ScriptCaptureStatus != "complete" || len(in.Scripts) != 1 {
		t.Fatalf("capture = %q %+v, want complete with one script", in.ScriptCaptureStatus, in.Scripts)
	}
	got := in.Scripts[0]
	wantHash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	if got.Path != filepath.Join(dir, "pay.sh") || !got.Complete || got.Content != body || got.SHA256 != wantHash || got.Bytes != int64(len(body)) {
		t.Fatalf("snapshot = %+v, want path/hash/body", got)
	}
	// Human-safe regression: an incomplete snapshot must never stay allow.
	action, reason := guardIncompleteScripts(in, "allow", "ok")
	if action != "allow" {
		t.Fatalf("complete snapshot escalated: %s %s", action, reason)
	}
}

func TestBuildReviewInputIncompleteScriptSnapshotEscalates(t *testing.T) {
	dir := t.TempDir()
	ctx := WithReviewWorkingDirectory(t.Context(), dir)
	for name, command := range map[string]string{
		"missing": "bash missing.sh",
		"dynamic": `bash "$RUNNER"`,
	} {
		args, _ := json.Marshal(map[string]string{"command": command})
		in, err := BuildReviewInput(ctx, "Bash", args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if in.ScriptCaptureStatus != "incomplete" {
			t.Fatalf("%s: status = %q, want incomplete", name, in.ScriptCaptureStatus)
		}
		action, reason := guardIncompleteScripts(in, "allow", "ok")
		if action != "ask" || !strings.Contains(reason, "incomplete script snapshot") {
			t.Fatalf("%s: guard = %s %q, want ask", name, action, reason)
		}
	}
	args, _ := json.Marshal(map[string]string{"command": "cat notes.txt"})
	in, err := BuildReviewInput(ctx, "Bash", args)
	if err != nil {
		t.Fatal(err)
	}
	if in.ScriptCaptureStatus != "" || len(in.Scripts) != 0 {
		t.Fatalf("plain call gained script fields: %+v", in)
	}
}
