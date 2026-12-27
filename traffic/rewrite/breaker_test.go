package rewrite

import (
	"net/http"
	"testing"
)

func TestRuleCircuitOpensAfterConsecutiveErrors(t *testing.T) {
	log := &ErrorLog{}
	s := compile(t, Options{Errors: log}, rule(1, PhaseRequest, 0, Matchers{}, setHeader("X-A", "v")))
	req := Input{Request: Request{Method: "GET", URL: mustURL("http://h.example/"), Header: http.Header{}}}
	if res := s.Apply(PhaseRequest, req); !res.Changed {
		t.Fatal("rule must apply before any errors")
	}
	for i := 0; i < circuitFailThreshold; i++ {
		s.NoteError(1, ErrClassTransport)
	}
	if !log.Suppressed(1) {
		t.Fatal("circuit must open after consecutive errors")
	}
	res := s.Apply(PhaseRequest, req)
	if res.Changed {
		t.Fatal("suppressed rule must not rewrite the request")
	}
	found := false
	for _, l := range res.Lines {
		if l.Outcome == OutcomeSkipped && l.Reason == ReasonCircuitOpen {
			found = true
		}
	}
	if !found {
		t.Fatalf("trace missing circuit-open skip: %+v", res.Lines)
	}
	s.NoteSuccess(1)
	if log.Suppressed(1) {
		t.Fatal("success must reset the rule circuit")
	}
	if res := s.Apply(PhaseRequest, req); !res.Changed {
		t.Fatal("rule must apply again after recovery")
	}
}
