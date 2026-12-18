package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestDuplicateProfileCopiesCredentials covers POST /api/llm/profiles/{id}/duplicate:
// the copy keeps the stored API key and proxy, is not the active profile, and gets
// a "(copy)" name — so the operator tweaks a model without re-entering credentials.
func TestDuplicateProfileCopiesCredentials(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-dup", Format: "openai", Model: "gpt-test", APIKey: "sk-test-1234", Proxy: "http://127.0.0.1:9999", IsDefault: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name LIKE $1`, "t-dup%") })

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/llm/profiles/"+strconv.FormatInt(id, 10)+"/duplicate", nil)
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	s.pgDuplicateProfile(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ID == 0 || out.ID == id {
		t.Fatalf("duplicate must return the new id, got %v", out)
	}

	copied, err := m.pg.ProfileByID(out.ID)
	if err != nil || copied == nil {
		t.Fatalf("load copy: %v", err)
	}
	if copied.APIKey != "sk-test-1234" || copied.Proxy != "http://127.0.0.1:9999" {
		t.Fatalf("copy must carry the source credentials: key=%q proxy=%q", copied.APIKey, copied.Proxy)
	}
	if copied.IsDefault {
		t.Fatal("copy must not become the active profile")
	}
	if copied.Name != "t-dup (copy)" {
		t.Fatalf("copy name = %q, want %q", copied.Name, "t-dup (copy)")
	}
	// The source stays active: exactly one default remains.
	if act, err := m.pg.ActiveProfile(); err != nil || act == nil || act.ID != id {
		t.Fatalf("source profile must remain active, got active=%v err=%v", act, err)
	}
}
