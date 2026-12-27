package server

import (
	"testing"
	"time"
)

func TestAskOperatorHandoffTimeoutEnv(t *testing.T) {
	t.Setenv("ARTEX_ASK_OPERATOR_TIMEOUT_SECONDS", "")
	if got := askOperatorHandoffTimeout(); got != 10*time.Minute {
		t.Fatalf("default timeout=%s", got)
	}
	t.Setenv("ARTEX_ASK_OPERATOR_TIMEOUT_SECONDS", "120")
	if got := askOperatorHandoffTimeout(); got != 2*time.Minute {
		t.Fatalf("configured timeout=%s", got)
	}
	t.Setenv("ARTEX_ASK_OPERATOR_TIMEOUT_SECONDS", "0")
	if got := askOperatorHandoffTimeout(); got != 0 {
		t.Fatalf("disabled timeout=%s", got)
	}
	t.Setenv("ARTEX_ASK_OPERATOR_TIMEOUT_SECONDS", "bogus")
	if got := askOperatorHandoffTimeout(); got != 10*time.Minute {
		t.Fatalf("bogus timeout fallback=%s", got)
	}
}

func TestTaskIDParamSchemaAcceptsStringOrInteger(t *testing.T) {
	p := taskIDParam("task id")
	types, ok := p["type"].([]any)
	if !ok || len(types) != 2 || types[0] != "string" || types[1] != "integer" {
		t.Fatalf("taskIDParam schema=%v", p["type"])
	}
}
