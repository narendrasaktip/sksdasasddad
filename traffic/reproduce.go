package traffic

import (
	"net/url"
	"regexp"
	"strings"
)

// StepRef is one reproduction step's verbatim request/response text, to be
// resolved to the real recorded exchange that cites it.
type StepRef struct {
	Request  string `json:"request"`
	Response string `json:"response"`
}

// likeContains wraps s for a SQL LIKE %s% with ESCAPE '\'.
func likeContains(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

var reLongToken = regexp.MustCompile(`[A-Za-z0-9]{8,}`)

// respDiscriminators returns candidate strings from a step's response, in
// priority order, to disambiguate same-request exchanges: distinctive long
// tokens first (they survive paraphrase), then the verbatim leading slice.
func respDiscriminators(resp string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range reLongToken.FindAllString(resp, -1) {
		if len(out) >= 5 {
			break
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if p := bodyPhrase(resp); p != "" {
		out = append(out, p)
	}
	return out
}

// queryIDs returns up to 10 exchange ids matching where (newest first).
func (t *Traffic) queryIDs(where string, args []any) []string {
	rows, err := t.db.Query(`SELECT id FROM exchanges WHERE `+where+` ORDER BY ts DESC LIMIT 10`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil
	}
	return ids
}

// ResolveSteps maps an ORDERED list of reproduction steps to real recorded
// exchanges, constrained to a traffic time window [sinceUnix, untilUnix] (Unix
// seconds). Steps resolve in order — each step's exchange must come at-or-after
// the previous step's, which disambiguates repeated identical requests. Per
// step: narrow method+path, refine by body/query/response discriminators (each
// applied only while ≥1 candidate remains — an over-specific paraphrased field
// never drops the match to zero), then pick the earliest candidate at-or-after
// the previous step's timestamp. Returns one exchange id per step ("" when
// unresolved).
func (t *Traffic) ResolveSteps(sinceUnix, untilUnix int64, steps []StepRef) []string {
	out := make([]string, len(steps))
	cursor := int64(0) // previous step's exchange ts (chronological lower bound)
	for i, st := range steps {
		method, path, query, bodyToken := parseStepRequest(st.Request)
		if method == "" || path == "" {
			continue
		}
		if id, ts, ok := t.resolveStepInWindow(sinceUnix, untilUnix, cursor, method, path, query, bodyToken, st.Response); ok {
			out[i] = id
			cursor = ts
		}
	}
	return out
}

func (t *Traffic) resolveStepInWindow(sinceUnix, untilUnix, cursor int64, method, path, query, bodyToken, respText string) (string, int64, bool) {
	where := `method=? AND url LIKE ? ESCAPE '\' AND ts BETWEEN ? AND ? AND ts >= ?`
	args := []any{strings.ToUpper(method), likeContains(path), sinceUnix, untilUnix, cursor}
	// tryNarrow applies a discriminator only if it still leaves ≥1 candidate, so
	// a paraphrased/over-specific field cannot zero out a match that should hit.
	tryNarrow := func(cond string, arg any) {
		w, a := where+" AND "+cond, append(append([]any{}, args...), arg)
		if len(t.queryIDs(w, a)) >= 1 {
			where, args = w, a
		}
	}
	if t.fts && bodyToken != "" {
		tryNarrow(`rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, ftsQuote(bodyToken))
	}
	if query != "" {
		tryNarrow(`url LIKE ? ESCAPE '\'`, likeContains(query))
	}
	if t.fts {
		for _, disc := range respDiscriminators(respText) {
			if len(t.queryIDs(where, args)) <= 1 {
				break
			}
			tryNarrow(`rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, ftsQuote(disc))
		}
	}
	var id string
	var ts int64
	err := t.db.QueryRow(`SELECT id, ts FROM exchanges WHERE `+where+` ORDER BY ts ASC LIMIT 1`, args...).Scan(&id, &ts)
	if err != nil {
		return "", 0, false
	}
	return id, ts, true
}

// Reproduction-step request parsing: a step's "request" is either a verbatim
// HTTP packet or the command the agent ran (curl/shell), both resolved to a
// real recorded exchange.
var (
	reHTTPReqLine = regexp.MustCompile(`^([A-Z]+)\s+(\S+)\s+HTTP/\S*\s*$`)
	reURLInText   = regexp.MustCompile("https?://[^\\s\"'`;)<>]+")
	reCurlMethod  = regexp.MustCompile(`(?:-X|--request)\s+([A-Za-z]+)`)
	reBodyFlag    = regexp.MustCompile(`(?:^|\s)(?:-F|--form|-d|--data|--data-raw|--data-binary)(?:\s|=)`)
	reUploadName  = regexp.MustCompile(`filename=["']?([^"'\s;,]+)`)
	reCurlData    = regexp.MustCompile(`(?:-d|--data(?:-raw|-binary)?)[ =]\s*["']?([^"'\n]+)`)
)

// parseStepRequest extracts method, url PATH (query stripped), url QUERY, and a
// body discriminator token from a step's request text.
func parseStepRequest(text string) (method, path, query, bodyToken string) {
	// 1) Raw HTTP request packet.
	if m := reHTTPReqLine.FindStringSubmatch(firstNonEmptyLine(text)); m != nil {
		method = strings.ToUpper(m[1])
		path, query = splitQuery(m[2])
		if i := strings.Index(text, "\n\n"); i >= 0 {
			body := text[i+2:]
			if m := reUploadName.FindStringSubmatch(body); m != nil {
				bodyToken = m[1]
			} else {
				bodyToken = bodyPhrase(body)
			}
		}
		return
	}
	// 2) curl / shell command citing the target URL.
	u := reURLInText.FindString(text)
	if u == "" {
		return "", "", "", ""
	}
	if parsed, err := url.Parse(u); err == nil && parsed.Path != "" {
		path, query = parsed.Path, parsed.RawQuery
	} else {
		path, query = splitQuery(u)
	}
	if m := reCurlMethod.FindStringSubmatch(text); m != nil {
		method = strings.ToUpper(m[1])
	} else if reBodyFlag.MatchString(text) {
		method = "POST"
	} else {
		method = "GET"
	}
	if method != "GET" && method != "HEAD" {
		if m := reUploadName.FindStringSubmatch(text); m != nil {
			bodyToken = m[1]
		} else if m := reCurlData.FindStringSubmatch(text); m != nil {
			bodyToken = bodyPhrase(m[1])
		}
	}
	return
}

func firstNonEmptyLine(s string) string {
	for _, ln := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(ln); t != "" {
			return t
		}
	}
	return ""
}

func splitQuery(target string) (path, query string) {
	if i := strings.IndexByte(target, '?'); i >= 0 {
		return target[:i], target[i+1:]
	}
	return target, ""
}

// bodyPhrase returns the verbatim leading slice of a body used as the trigram
// disambiguator (empty when too short for the trigram tokenizer).
func bodyPhrase(body string) string {
	b := strings.TrimSpace(body)
	r := []rune(b)
	if len(r) < 3 {
		return ""
	}
	if len(r) > 400 {
		r = r[:400]
	}
	return string(r)
}
