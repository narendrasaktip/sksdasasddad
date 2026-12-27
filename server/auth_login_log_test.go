package server

import (
	"bytes"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoginAttemptsAreLogged(t *testing.T) {
	clk := newFakeClock()
	_, post := loginServer(t, clk)
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	const ip = "192.0.2.10:40000"
	post(ip, "wrong-password", map[string]string{"User-Agent": "test-agent/1.0"})
	if w := post(ip, oldPassword, map[string]string{"User-Agent": "test-agent/1.0"}); w.Code != 200 {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	out := buf.String()
	for _, want := range []string{
		"[auth] login failed ip=192.0.2.10 user=\"ARTEX\" reason=invalid_password ua=\"test-agent/1.0\"",
		"[auth] login succeeded ip=192.0.2.10 user=\"ARTEX\"",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q\nlog:\n%s", want, out)
		}
	}
	if strings.Contains(out, oldPassword) {
		t.Fatalf("password leaked into login log: %s", out)
	}
}

func TestLoginInvalidUsernameLogged(t *testing.T) {
	clk := newFakeClock()
	s := &Server{loginLimit: newLoginLimiter(clk.now)}
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	getSetting := func(string) (string, bool, error) { return "", false, nil }
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"mallory","password":"x"}`))
	r.RemoteAddr = "192.0.2.11:40000"
	w := httptest.NewRecorder()
	s.login(w, r, getSetting)
	if out := buf.String(); !strings.Contains(out, `user="mallory" reason=invalid_username`) {
		t.Fatalf("invalid username not logged: %s", out)
	}
}
