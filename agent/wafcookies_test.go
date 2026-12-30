package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSetCookieLine(t *testing.T) {
	name, value, remove, ok := parseSetCookieLine("cf_clearance=abc123; Domain=.example.test; Path=/; Max-Age=3600")
	if !ok || name != "cf_clearance" || value != "abc123" || remove {
		t.Fatalf("parse: %q %q %v %v", name, value, remove, ok)
	}
	if _, _, remove, ok := parseSetCookieLine("session=; Max-Age=0"); !ok || !remove {
		t.Fatalf("deletion cookie not flagged: %v %v", remove, ok)
	}
	if _, _, _, ok := parseSetCookieLine("not-a-cookie"); ok {
		t.Fatal("malformed set-cookie accepted")
	}
}

func TestWafCookieJarPersistsPerTaskHost(t *testing.T) {
	dir := t.TempDir()
	taskID := "task-42"
	wafJar.Clear(taskID, "a.example.test", dir)
	if n := wafJar.Merge(taskID, "a.example.test", dir, []string{
		"cf_clearance=tok; Path=/; Max-Age=3600",
		"csrftoken=x; Path=/",
	}); n != 2 {
		t.Fatalf("saved=%d, want 2", n)
	}
	got := wafJar.Load(taskID, "A.EXAMPLE.TEST", dir) // host is case-insensitive
	if got["cf_clearance"] != "tok" || got["csrftoken"] != "x" {
		t.Fatalf("load mismatch: %v", got)
	}
	if other := wafJar.Load(taskID, "b.example.test", dir); len(other) != 0 {
		t.Fatalf("jar leaked across hosts: %v", other)
	}
	info, err := os.Stat(filepath.Join(dir, "waf_cookies.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("jar file mode=%o, want 600", info.Mode().Perm())
	}
	// Expiring/deleting the cookie removes it.
	if n := wafJar.Merge(taskID, "a.example.test", dir, []string{"csrftoken=; Max-Age=0"}); n != 1 {
		t.Fatalf("deletion changed=%d, want 1", n)
	}
	if got := wafJar.Load(taskID, "a.example.test", dir); got["csrftoken"] != "" || got["cf_clearance"] != "tok" {
		t.Fatalf("after delete: %v", got)
	}
	wafJar.Clear(taskID, "a.example.test", dir)
	if got := wafJar.Load(taskID, "a.example.test", dir); len(got) != 0 {
		t.Fatalf("clear left cookies: %v", got)
	}
}

func TestMergeWafCookieMapFromExport(t *testing.T) {
	dir := t.TempDir()
	taskID := "task-77"
	if n := MergeWafCookieMap(taskID, "target.example", dir, map[string]string{
		"cf_clearance": "clear-tok",
		"__cf_bm":      "bm-tok",
	}); n != 2 {
		t.Fatalf("merged=%d, want 2", n)
	}
	if got := wafJar.Load(taskID, "target.example", dir); got["cf_clearance"] != "clear-tok" || got["__cf_bm"] != "bm-tok" {
		t.Fatalf("load mismatch: %v", got)
	}
	if n := MergeWafCookieMap(taskID, "target.example", dir, map[string]string{
		"cf_clearance": "clear-tok",
		"__cf_bm":      "bm-tok",
	}); n != 0 {
		t.Fatalf("identical re-export changed=%d, want 0", n)
	}
	wafJar.Clear(taskID, "target.example", dir)
}

func TestWafUAExportReused(t *testing.T) {
	dir := t.TempDir()
	if !MergeWafUA("task-88", "target.example", dir, "Mozilla/5.0 TestUA") {
		t.Fatal("first UA save should change")
	}
	if MergeWafUA("task-88", "target.example", dir, "Mozilla/5.0 TestUA") {
		t.Fatal("identical UA should not report change")
	}
	if got := LoadWafUA("task-88", "TARGET.EXAMPLE", dir); got != "Mozilla/5.0 TestUA" {
		t.Fatalf("LoadWafUA = %q", got)
	}
	if got := LoadWafUA("task-88", "other.example", dir); got != "" {
		t.Fatalf("UA leaked to other host: %q", got)
	}
}
