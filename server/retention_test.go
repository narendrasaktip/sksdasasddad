package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupStalePortableDirs(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	fresh := now.Add(-time.Hour)
	mk := func(rel string, mod time.Time) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
		return p
	}
	oldExport := mk(".exports/stale/payload.bin", old)
	stalePartial := mk("imports/upload-1.tar.zst.partial", old)
	staleRestore := mk(".restore/old-extract/manifest.json", old)
	freshExport := mk(".exports/live/payload.bin", fresh)
	freshImport := mk("imports/upload-2.tar.zst", fresh)
	// The sweeper judges the top-level work directory's own mtime.
	for _, dir := range []string{".exports/stale", ".restore/old-extract"} {
		p := filepath.Join(root, dir)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}

	if err := cleanupStalePortableDirs(root, now, defaultRetentionTempAge); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{oldExport, stalePartial, staleRestore} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("stale path survived: %s", p)
		}
	}
	for _, p := range []string{freshExport, freshImport} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("fresh path removed: %s (%v)", p, err)
		}
	}
}

func TestRetentionEnvDefaults(t *testing.T) {
	t.Setenv("ARTEX_RETENTION_ARCHIVE_DAYS", "")
	if got := retentionArchiveDays(); got != defaultRetentionArchiveDays {
		t.Fatalf("default archive days=%d", got)
	}
	t.Setenv("ARTEX_RETENTION_ARCHIVE_DAYS", "0")
	if got := retentionArchiveDays(); got != 0 {
		t.Fatalf("disabled archive days=%d", got)
	}
	t.Setenv("ARTEX_RETENTION_ARCHIVE_DAYS", "bogus")
	if got := retentionArchiveDays(); got != defaultRetentionArchiveDays {
		t.Fatalf("bogus archive days=%d", got)
	}
}
