package report

import (
	"bytes"
	"testing"
)

func TestPDFFromMarkdown(t *testing.T) {
	raw := PDFFromMarkdown("# Report\n\n## Findings\n\n- IDOR on /invoice\n" + string(bytes.Repeat([]byte("x"), 200)))
	if !bytes.HasPrefix(raw, []byte("%PDF-1.4")) || !bytes.Contains(raw, []byte("%%EOF")) {
		t.Fatalf("not a PDF: %q", raw[:min(40, len(raw))])
	}
	if !bytes.Contains(raw, []byte("Findings")) || !bytes.Contains(raw, []byte("IDOR on /invoice")) {
		t.Fatal("report text missing from PDF")
	}
}
