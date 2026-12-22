package agent

import (
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Operator-approved scope is the same set the sandbox egress policy enforces;
// agent/auto rows and expanded rows must stay out so the planner never treats
// coverage-only scope as authorization.
func TestAuthorizedScopeOverviewFiltersAndLabels(t *testing.T) {
	got := authorizedScopeOverview([]db.TaskScope{
		{Kind: "root_domain", Domain: "app.example.test", ApprovedByOperator: true},
		{Kind: "subdomain", Domain: "api.app.example.test", ApprovedByOperator: true},
		{Kind: "subdomain", Domain: "auto.app.example.test", Source: "auto"},
		{Kind: "root_domain", Domain: "expanded.example.test", ApprovedByOperator: true, Expanded: true},
		{Kind: "company", CompanyName: "Acme", Value: "7", ApprovedByOperator: true},
	})
	if got == nil {
		t.Fatal("expected approved scope")
	}
	if got["note"] == "" {
		t.Fatal("scope note missing")
	}
	entries, _ := got["entries"].([]map[string]any)
	want := []map[string]any{
		{"kind": "root_domain", "value": "app.example.test"},
		{"kind": "subdomain", "value": "api.app.example.test"},
		{"kind": "company", "value": "Acme"},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries = %#v, want %#v", entries, want)
	}
	if authorizedScopeOverview([]db.TaskScope{{Kind: "subdomain", Domain: "auto.example.test", Source: "auto"}}) != nil {
		t.Fatal("unapproved auto scope must not be exposed as authorized")
	}
}
