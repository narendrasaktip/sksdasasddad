package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

const (
	settingTOTPSecret  = "auth_totp_secret"
	settingTOTPEnabled = "auth_totp_enabled"
	settingTOTPPending = "auth_totp_pending"
)

func newTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

func totpCodeAt(secret string, t time.Time) (string, error) {
	secret = strings.ToUpper(strings.TrimSpace(secret))
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(t.Unix() / 30)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, raw)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code), nil
}

func verifyTOTP(secret, code string) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 || secret == "" {
		return false
	}
	now := time.Now()
	for _, delta := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		want, err := totpCodeAt(secret, now.Add(delta))
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func totpOtpauthURL(secret string) string {
	return "otpauth://totp/ARTEX?secret=" + url.QueryEscape(secret) +
		"&issuer=ARTEX&algorithm=SHA1&digits=6&period=30"
}

func (s *Server) totpState(pg *db.DB) (enabled bool, secret string, err error) {
	if pg == nil {
		return false, "", nil
	}
	en, _, err := pg.GetSetting(settingTOTPEnabled)
	if err != nil {
		return false, "", err
	}
	sec, _, err := pg.GetSetting(settingTOTPSecret)
	if err != nil {
		return false, "", err
	}
	return strings.EqualFold(strings.TrimSpace(en), "true") && strings.TrimSpace(sec) != "", strings.TrimSpace(sec), nil
}

func randomSessionID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("s%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func (s *Server) createSession(id, ip, ua string) {
	if s == nil || id == "" || s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.m.pg.CreateAuthSession(id, ip, ua, time.Now().Add(jwtTTL)); err != nil {
		logAuthAttempt("WARN", "session", ip, "", "create_failed: "+err.Error(), ua)
	}
}

// legacySessionID derives a stable tracking id for pre-session JWTs (no jti),
// so already-logged-in browsers show up without forcing a logout.
func legacySessionID(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return "token-" + hex.EncodeToString(sum[:12])
}

// requireActiveSession checks a JWT's jti against auth_sessions. Tokens minted
// before session tracking (empty jti) are registered lazily under a token hash.
func (s *Server) requireActiveSession(tok, ip, ua string) (string, bool) {
	sid := jwtSessionID(tok, s.jwtKey)
	if sid == "" {
		if tok == "" {
			return "", false
		}
		sid = legacySessionID(tok)
		if s.m != nil && s.m.pg != nil {
			_ = s.m.pg.CreateAuthSession(sid, ip, ua, time.Now().Add(jwtTTL))
		}
		return sid, true
	}
	if s.m == nil || s.m.pg == nil {
		return sid, true
	}
	ok, err := s.m.pg.AuthSessionActive(sid)
	return sid, err == nil && ok
}

func (s *Server) touchSession(sid, ip, ua string) {
	if sid == "" || s.m == nil || s.m.pg == nil {
		return
	}
	now := time.Now().Unix()
	if v, ok := s.sessionTouch.Load(sid); ok {
		if t, ok := v.(int64); ok && now-t < 60 {
			return
		}
	}
	s.sessionTouch.Store(sid, now)
	_ = s.m.pg.TouchAuthSession(sid, ip, ua)
}

func (s *Server) authSessionsList(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	list, err := s.m.pg.ListAuthSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	current := s.sessionIDFromRequest(r)
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		out = append(out, map[string]any{
			"id": item.ID, "ip": item.IP, "user_agent": item.UserAgent,
			"created_at": item.CreatedAt, "last_seen_at": item.LastSeenAt, "expires_at": item.ExpiresAt,
			"current": item.ID == current,
		})
	}
	writeJSON(w, 200, map[string]any{"sessions": out, "current": current})
}

func (s *Server) authSessionRevoke(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "session id required")
		return
	}
	if err := s.m.pg.RevokeAuthSession(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) authSessionsRevokeOthers(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	n, err := s.m.pg.RevokeOtherAuthSessions(s.sessionIDFromRequest(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "revoked": n})
}

func (s *Server) sessionIDFromRequest(r *http.Request) string {
	tok := extractToken(r)
	if sid := jwtSessionID(tok, s.jwtKey); sid != "" {
		return sid
	}
	if tok != "" && s.sessionOK(tok) {
		return legacySessionID(tok)
	}
	return ""
}

func (s *Server) totpStatus(w http.ResponseWriter, r *http.Request) {
	enabled, _, err := s.totpState(s.m.pg)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"enabled": enabled})
}

func (s *Server) totpSetup(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if enabled, _, err := s.totpState(s.m.pg); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	} else if enabled {
		writeErr(w, 409, "two-factor authentication is already enabled; disable it first")
		return
	}
	secret, err := newTOTPSecret()
	if err != nil {
		writeErr(w, 500, "generate TOTP secret failed")
		return
	}
	if err := s.m.pg.SetSetting(settingTOTPPending, secret); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"secret": secret, "otpauth_url": totpOtpauthURL(secret)})
}

func (s *Server) totpEnable(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	secret, _, err := s.m.pg.GetSetting(settingTOTPPending)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	secret = strings.TrimSpace(secret)
	if secret == "" || !verifyTOTP(secret, req.Code) {
		writeErr(w, 400, "invalid authenticator code")
		return
	}
	if err := s.m.pg.SetSetting(settingTOTPSecret, secret); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.pg.SetSetting(settingTOTPEnabled, "true"); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = s.m.pg.SetSetting(settingTOTPPending, "")
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": true})
}

func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	hash, ok, err := s.m.pg.GetSetting(s.passwordHashKey())
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
		writeErr(w, 401, "current password is wrong")
		return
	}
	if _, secret, err := s.totpState(s.m.pg); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	} else if secret != "" && !verifyTOTP(secret, req.Code) {
		writeErr(w, 400, "invalid authenticator code")
		return
	}
	for _, key := range []string{settingTOTPEnabled, settingTOTPSecret, settingTOTPPending} {
		if err := s.m.pg.SetSetting(key, ""); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": false})
}
