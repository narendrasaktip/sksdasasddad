package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// TaskProfile is the automatically derived context of a target: what kind of
// business it is, which surfaces and payment flows it seems to have, and which
// technologies the goal text names. It is descriptive metadata only; it never
// grants scope or replaces task_scope.
type TaskProfile struct {
	BusinessCategory string   `json:"business_category"`
	BusinessModel    string   `json:"business_model"`
	TechStack        []string `json:"tech_stack,omitempty"`
	Surfaces         []string `json:"surfaces,omitempty"`
	AuthModel        []string `json:"auth_model,omitempty"`
	PaymentFlow      []string `json:"payment_flow,omitempty"`
	Confidence       string   `json:"confidence,omitempty"`
	Source           string   `json:"source,omitempty"`
}

// DeriveTaskProfile classifies a task from the operator's description and goal.
// It is deliberately deterministic and conservative: an unknown target gets
// business_category "general" and empty lists, so existing planning behaviour is
// unchanged.
func DeriveTaskProfile(description, goal string) TaskProfile {
	text := strings.ToLower(description + " " + goal)
	p := TaskProfile{BusinessCategory: "general", BusinessModel: "unknown", Confidence: "low", Source: "goal_text"}
	add := func(dst *[]string, seen map[string]bool, value string) {
		if value != "" && !seen[value] {
			seen[value] = true
			*dst = append(*dst, value)
		}
	}
	techSeen, surfSeen, authSeen, paySeen := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	switch {
	case containsAny(text, "top up", "topup", "top-up", "voucher", "steam wallet", "diamond", "game", "games", "gaming", "voca", "genshin", "free fire", "mobile legends"):
		p.BusinessCategory = "game-topup"
		p.BusinessModel = "digital-voucher-checkout"
	case containsAny(text, "ecommerce", "e-commerce", "marketplace", "shop", "store", "cart", "checkout", "product"):
		p.BusinessCategory = "ecommerce"
		p.BusinessModel = "online-store"
	}
	for _, t := range []struct{ key, value string }{
		{"next.js", "nextjs"}, {"nextjs", "nextjs"}, {"react", "react"}, {"vue", "vue"},
		{"laravel", "laravel"}, {"wordpress", "wordpress"}, {"php", "php"}, {"node", "nodejs"},
		{"cloudflare", "cloudflare"}, {"aws", "aws"}, {"firebase", "firebase"},
	} {
		if strings.Contains(text, t.key) {
			add(&p.TechStack, techSeen, t.value)
		}
	}
	for _, t := range []struct{ key, value string }{
		{"invoice", "invoice"}, {"order", "order"}, {"realtime", "realtime"}, {"real-time", "realtime"},
		{"websocket", "websocket"}, {"websocket", "websocket"}, {"payment", "payment"}, {"pembayaran", "payment"},
		{"callback", "payment-callback"}, {"topup", "topup"}, {"top up", "topup"}, {"voucher", "voucher"},
		{"login", "login"}, {"register", "register"}, {"auth", "auth"}, {"upload", "upload"},
		{"dashboard", "dashboard"}, {"merchant", "merchant"}, {"api", "api"},
	} {
		if strings.Contains(text, t.key) {
			add(&p.Surfaces, surfSeen, t.value)
		}
	}
	for _, t := range []struct{ key, value string }{
		{"guest", "guest"}, {"member", "member"}, {"login", "member"}, {"akun", "member"},
		{"merchant", "merchant"}, {"bisnis", "merchant"}, {"seller", "merchant"},
		{"captcha", "captcha"}, {"recaptcha", "captcha"}, {"turnstile", "captcha"}, {"otp", "otp"},
	} {
		if strings.Contains(text, t.key) {
			add(&p.AuthModel, authSeen, t.value)
		}
	}
	for _, t := range []struct{ key, value string }{
		{"qris", "qris"}, {"virtual account", "va"}, {"va ", "va"}, {"callback", "callback"},
		{"voucher", "voucher-code"}, {"steam wallet", "voucher-code"}, {"manual", "manual-approval"},
	} {
		if strings.Contains(text, t.key) {
			add(&p.PaymentFlow, paySeen, t.value)
		}
	}
	if p.BusinessCategory != "general" || len(p.Surfaces) > 0 || len(p.TechStack) > 0 {
		p.Confidence = "medium"
	}
	return p
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func (d *DB) UpsertTaskProfile(taskID int64, p TaskProfile) error {
	if d == nil || taskID <= 0 {
		return nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = d.Exec(`INSERT INTO task_profiles(task_id, profile, updated_at) VALUES ($1, $2::jsonb, now())
ON CONFLICT (task_id) DO UPDATE SET profile=$2::jsonb, updated_at=now()`, taskID, string(raw))
	return err
}

func (d *DB) GetTaskProfile(taskID int64) (TaskProfile, bool, error) {
	var p TaskProfile
	if d == nil || taskID <= 0 {
		return p, false, nil
	}
	var raw string
	err := d.QueryRow(`SELECT profile::text FROM task_profiles WHERE task_id=$1`, taskID).Scan(&raw)
	if err == sql.ErrNoRows {
		return p, false, nil
	}
	if err != nil {
		return p, false, err
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return TaskProfile{}, false, err
	}
	return p, true, nil
}

// EnsureTaskProfile returns an existing profile or derives and stores one from
// the task's original description/goal (covers tasks created before migration
// 0036). It never rewrites an existing stored profile.
func (d *DB) EnsureTaskProfile(taskID int64) (TaskProfile, error) {
	if d == nil || taskID <= 0 {
		return TaskProfile{}, nil
	}
	if p, ok, err := d.GetTaskProfile(taskID); err == nil && ok {
		return p, nil
	}
	var desc, goal string
	err := d.QueryRow(`SELECT COALESCE(t.description,''), COALESCE(t.goal,'') FROM tasks t WHERE t.id=$1 AND t.deleted_at IS NULL`, taskID).Scan(&desc, &goal)
	if err != nil {
		if err == sql.ErrNoRows {
			return TaskProfile{}, nil
		}
		return TaskProfile{}, err
	}
	p := DeriveTaskProfile(desc, goal)
	if err := d.UpsertTaskProfile(taskID, p); err != nil {
		return p, err
	}
	return p, nil
}

// PatternCard is a reusable technique distilled from a verified finding in
// another task. It carries the method and verification oracle, never target
// credentials or scope authorization.
type PatternCard struct {
	PatternKey       string   `json:"pattern_key"`
	VulnClass        string   `json:"vulnclass"`
	Technique        string   `json:"technique"`
	Surface          string   `json:"surface,omitempty"`
	BusinessCategory string   `json:"business_category,omitempty"`
	TechStack        []string `json:"tech_stack,omitempty"`
	Severity         string   `json:"severity,omitempty"`
	PoELevel         int      `json:"poe_level,omitempty"`
	Oracle           string   `json:"oracle,omitempty"`
	Pitfalls         string   `json:"pitfalls,omitempty"`
	Confidence       string   `json:"confidence,omitempty"`
	Relation         string   `json:"relation,omitempty"`
	SuccessCount     int      `json:"success_count"`
	FailCount        int      `json:"fail_count"`
	SourceTaskID     int64    `json:"source_task_id"`
	SourceFindingID  int64    `json:"source_finding_id"`
}

func deriveSurfaceFromText(s string) string {
	s = strings.ToLower(s)
	switch {
	case containsAny(s, "websocket", "wss://", "realtime", "real-time", "live feed", "socket.io"):
		return "realtime"
	case containsAny(s, "voucher", "steam wallet", "redeem", "gift code"):
		return "voucher"
	case containsAny(s, "payment", "callback", "qris", "checkout", "order", "jumlah", "price", "total_bayar", "invoice"):
		return "payment"
	case containsAny(s, "login", "register", "auth", "token", "otp", "captcha"):
		return "auth"
	case containsAny(s, "upload", "file"):
		return "upload"
	default:
		return "api"
	}
}

// DerivePatternCard distills one verified finding into a compact technique card.
func DerivePatternCard(f *DBFinding, profile TaskProfile) *PatternCard {
	if f == nil {
		return nil
	}
	text := strings.TrimSpace(f.Name)
	if text == "" {
		text = strings.TrimSpace(f.Summary)
	}
	if text == "" {
		return nil
	}
	if len([]rune(text)) > 240 {
		text = string([]rune(text)[:240]) + "…"
	}
	conf := "medium"
	if f.PoELevel >= 3 || f.VerificationStatus == VerificationVerified {
		conf = "high"
	}
	if f.PoELevel >= 4 {
		conf = "very-high"
	}
	return &PatternCard{
		PatternKey:       fmt.Sprintf("finding-%d", f.ID),
		VulnClass:        f.VulnClass,
		Technique:        text,
		Surface:          deriveSurfaceFromText(text + " " + f.Summary),
		BusinessCategory: profile.BusinessCategory,
		TechStack:        profile.TechStack,
		Severity:         f.Severity,
		PoELevel:         f.PoELevel,
		Oracle:           "confirm with a bound request/response and verbatim evidence quote",
		Pitfalls:         strings.TrimSpace(f.Counterevidence),
		Confidence:       conf,
		SuccessCount:     1,
		SourceTaskID:     derefInt64(f.TaskID),
		SourceFindingID:  f.ID,
	}
}

func derefInt64(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

// RelatedPatternCards returns verified findings from other tasks ranked by
// similarity to the current task profile. The caller only ever uses these as
// read-only technique hints; scope authorization stays with task_scope.
func (d *DB) RelatedPatternCards(taskID int64, limit int) ([]PatternCard, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 20 {
		limit = 8
	}
	profile, _ := d.EnsureTaskProfile(taskID)
	rows, err := d.Query(`
SELECT f.id, COALESCE(f.task_id,0), f.vulnclass, f.name, f.summary, f.severity,
       COALESCE(f.poel_level,0), COALESCE(f.verification_status,''), COALESCE(f.counterevidence,'')
FROM findings f
WHERE f.task_id IS NOT NULL AND f.task_id <> $1
  AND COALESCE(f.verification_status,'') = 'verified'
  AND f.status NOT IN ('false_positive','duplicate','ignored','risk_accepted')
ORDER BY f.id DESC LIMIT 200`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type scored struct {
		card  PatternCard
		score int
	}
	curTech := map[string]bool{}
	for _, t := range profile.TechStack {
		curTech[t] = true
	}
	curSurf := map[string]bool{}
	for _, s := range profile.Surfaces {
		curSurf[s] = true
	}
	var out []scored
	for rows.Next() {
		var f DBFinding
		var tid int64
		if rows.Scan(&f.ID, &tid, &f.VulnClass, &f.Name, &f.Summary, &f.Severity, &f.PoELevel, &f.VerificationStatus, &f.Counterevidence) != nil {
			continue
		}
		f.TaskID = &tid
		sp, _, _ := d.GetTaskProfile(tid)
		if sp.BusinessCategory == "" {
			sp.BusinessCategory = "general"
		}
		card := DerivePatternCard(&f, sp)
		if card == nil {
			continue
		}
		score := 0
		relation := d.TargetRelationForTasks(taskID, tid)
		card.Relation = relation
		if relation != "" {
			score += 3
		}
		if profile.BusinessCategory != "" && card.BusinessCategory == profile.BusinessCategory && profile.BusinessCategory != "general" {
			score += 2
		}
		for _, t := range card.TechStack {
			if curTech[t] {
				score += 2
			}
		}
		if card.Surface != "" && curSurf[card.Surface] {
			score++
		}
		if card.Surface == "realtime" || card.Surface == "payment" || card.Surface == "voucher" {
			score++ // high-signal payment/realtime patterns are broadly useful for top-up targets
		}
		if card.Confidence == "high" || card.Confidence == "very-high" {
			score++
		}
		out = append(out, scored{card: *card, score: score})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Merge outcome feedback (thumbs up/down recorded from the task UI).
	if len(out) > 0 {
		if fb, ferr := d.patternFeedbackMap(); ferr == nil {
			for i := range out {
				if f, ok := fb[out[i].card.PatternKey]; ok {
					out[i].card.SuccessCount += f.success
					out[i].card.FailCount = f.fail
					out[i].card.Confidence = patternConfidence(out[i].card.Confidence, out[i].card.SuccessCount, out[i].card.FailCount)
				}
			}
		}
	}
	// stable insertion sort by score desc then finding id desc
	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			if out[j].score > out[j-1].score || (out[j].score == out[j-1].score && out[j].card.SourceFindingID > out[j-1].card.SourceFindingID) {
				out[j], out[j-1] = out[j-1], out[j]
			} else {
				break
			}
		}
	}
	res := make([]PatternCard, 0, limit)
	for _, s := range out {
		res = append(res, s.card)
		if len(res) >= limit {
			break
		}
	}
	return res, nil
}

type patternFeedback struct{ success, fail int }

func (d *DB) patternFeedbackMap() (map[string]patternFeedback, error) {
	rows, err := d.Query(`SELECT pattern_key, success_count, fail_count FROM pattern_feedback`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]patternFeedback{}
	for rows.Next() {
		var key string
		var f patternFeedback
		if rows.Scan(&key, &f.success, &f.fail) != nil {
			continue
		}
		out[key] = f
	}
	return out, rows.Err()
}

// patternConfidence degrades a pattern when repeated attempts fail and promotes
// it when it succeeds repeatedly without failures.
func patternConfidence(base string, success, fail int) string {
	if fail >= 2*success && fail >= 2 {
		return "low"
	}
	if fail > 0 && fail*2 >= success {
		return "medium"
	}
	if success >= 3 && fail == 0 {
		return "very-high"
	}
	if success >= 2 && fail == 0 && base == "high" {
		return "very-high"
	}
	return base
}

// RecordPatternFeedback increments the success or failure counter of a pattern
// card. The note is bounded and stored as the latest feedback note.
func (d *DB) RecordPatternFeedback(patternKey string, success bool, note string) error {
	if d == nil {
		return nil
	}
	key := strings.TrimSpace(patternKey)
	if key == "" || len(key) > 128 {
		return fmt.Errorf("invalid pattern key")
	}
	if len([]rune(note)) > 500 {
		note = string([]rune(note)[:500])
	}
	incS, incF := 0, 1
	if success {
		incS, incF = 1, 0
	}
	_, err := d.Exec(`INSERT INTO pattern_feedback(pattern_key, success_count, fail_count, last_note, updated_at)
VALUES ($1, $2, $3, $4, now())
ON CONFLICT (pattern_key) DO UPDATE SET
  success_count = pattern_feedback.success_count + $2,
  fail_count = pattern_feedback.fail_count + $3,
  last_note = $4,
  updated_at = now()`, key, incS, incF, note)
	return err
}
