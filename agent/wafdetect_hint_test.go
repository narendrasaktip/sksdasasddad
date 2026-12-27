package agent

import (
	"context"
	"testing"
)

func TestNoteWAFBlockThreshold(t *testing.T) {
	ctx := context.Background()
	det := WAFDetection{Detected: true, Vendor: "cloudflare", Kind: "challenge"}
	c1, b1 := noteWAFBlock(ctx, nil, "https://block.example.test/x", det)
	c2, b2 := noteWAFBlock(ctx, nil, "https://block.example.test/y", det)
	if c1 != 1 || b1 {
		t.Fatalf("first block: count=%d blocked=%v", c1, b1)
	}
	if c2 < c1 || !b2 {
		t.Fatalf("second block must reach threshold: count=%d blocked=%v", c2, b2)
	}
	if c, b := noteWAFBlock(ctx, nil, "https://other.example.test/", det); c != 1 || b {
		t.Fatalf("different host must have its own counter: count=%d blocked=%v", c, b)
	}
}
