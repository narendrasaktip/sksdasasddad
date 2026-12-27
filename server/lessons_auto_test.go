package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPartitionAutoLessons(t *testing.T) {
	lessons := []db.Lesson{
		{ID: 1, Kind: "positive", Status: "candidate", Support: 1},
		{ID: 2, Kind: "positive", Status: "candidate", Support: 2},
		{ID: 3, Kind: "negative", Status: "adopted", Support: 1},
		{ID: 4, Kind: "caution", Status: "candidate", Support: 0},
	}
	inject, shadow := partitionAutoLessons(lessons)
	if len(inject) != 2 || len(shadow) != 2 {
		t.Fatalf("inject=%d shadow=%d, want 2/2", len(inject), len(shadow))
	}
	injected := map[int64]bool{}
	for _, l := range inject {
		injected[l.ID] = true
	}
	if !injected[2] || !injected[3] || injected[1] || injected[4] {
		t.Fatalf("unexpected partition: inject=%+v shadow=%+v", inject, shadow)
	}
}

func TestRSILessonsModeEnvAuto(t *testing.T) {
	t.Setenv("ARTEX_RSI_LESSONS", "auto")
	if got := rsiLessonsMode(); got != "auto" {
		t.Fatalf("env auto -> %q", got)
	}
}
