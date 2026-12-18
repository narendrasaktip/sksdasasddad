package sandbox

import (
	"context"
	"encoding/binary"
	"testing"
)

func buildAQuery(name string) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[4:6], 1) // QDCOUNT
	q[2] = 0x01                           // RD
	for _, lbl := range splitLabels(name) {
		q = append(q, byte(len(lbl)))
		q = append(q, lbl...)
	}
	q = append(q, 0)
	q = append(q, 0, 1, 0, 1) // QTYPE A, QCLASS IN
	return q
}

func splitLabels(name string) []string {
	var out []string
	cur := ""
	for _, r := range name {
		if r == '.' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// The policy-enforcing resolver answers an in-scope literal IP with an A
// record and refuses an out-of-scope one (REFUSED), so worker DNS cannot leak
// or resolve out of scope.
func TestDNSServerPolicy(t *testing.T) {
	pol, err := NewEgressPolicy("t", nil, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := &DNSServer{Policy: pol}
	q := buildAQuery("203.0.113.7")
	resp := srv.answer(context.Background(), q)
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("in-scope query must answer 1 A record, got len=%d", len(resp))
	}
	if resp[len(resp)-4] != 203 || resp[len(resp)-3] != 0 || resp[len(resp)-2] != 113 || resp[len(resp)-1] != 7 {
		t.Fatalf("wrong A record bytes in response")
	}
	out := srv.answer(context.Background(), buildAQuery("198.51.100.9"))
	if len(out) < 12 {
		t.Fatal("out-of-scope must produce a response")
	}
	if rcode := binary.BigEndian.Uint16(out[2:4]) & 0xF; rcode != 5 {
		t.Fatalf("out-of-scope rcode = %d, want REFUSED(5)", rcode)
	}
}
