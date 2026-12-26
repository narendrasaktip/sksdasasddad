package traffic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

// ResponseDriftSignals reports endpoints whose latest recorded response shape
// differs from the earliest one for the same host+method+template: status,
// content-type, or a response length that moved by more than 15% (min 64 B).
// That is the machine-detectable form of remediation drift — a route turning
// 404, a voucher stripped from the response, a body shrinking to an error
// page — so the planner sees it as a signal instead of rediscovering it.
//
// Shape comes from the exchanges table only: no bodies are read, so no
// target-controlled text leaves this function.
func (t *Traffic) ResponseDriftSignals(ctx context.Context, host string, includeSub bool, limit int) ([]PassiveSignal, error) {
	if strings.TrimSpace(host) == "" {
		return nil, errors.New("host is required: pass a bare host, host:port, or URL")
	}
	if t == nil || t.db == nil {
		return nil, errors.New("traffic store is not initialized")
	}
	hostName, port, err := normalizeSearchHost(host)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = signalDefaultLimit
	}
	if limit > signalMaxLimit {
		limit = signalMaxLimit
	}
	sub := includeSub && net.ParseIP(hostName) == nil && port == ""
	whereSQL, whereArgs := buildSignalWhere(hostName, port, sub)
	q := `SELECT e.id, lower(e.host), e.method, COALESCE(e.url_template,''), e.status,
		COALESCE(e.content_type,''), COALESCE(e.resp_len,0), COALESCE(e.ts,0)
		FROM exchanges e WHERE ` + whereSQL + ` ORDER BY e.ts ASC, e.id ASC LIMIT 4000`
	rows, err := t.db.QueryContext(ctx, q, whereArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type shape struct {
		status int
		ctype  string
		length int
	}
	type span struct {
		rowHost string
		method  string
		tmpl    string
		first   shape
		firstID string
		firstTS int64
		last    shape
		lastID  string
		lastTS  int64
		count   int
	}
	byKey := map[string]*span{}
	var order []string
	for rows.Next() {
		var id, rowHost, method, tmpl, ctype string
		var status, length int
		var ts int64
		if err := rows.Scan(&id, &rowHost, &method, &tmpl, &status, &ctype, &length, &ts); err != nil {
			return nil, err
		}
		tmpl = sanitizeSignalTemplate(tmpl)
		key := rowHost + "|" + method + "|" + tmpl
		s := byKey[key]
		if s == nil {
			s = &span{rowHost: rowHost, method: method, tmpl: tmpl, firstID: id, firstTS: ts}
			s.first = shape{status: status, ctype: ctype, length: length}
			byKey[key] = s
			order = append(order, key)
		}
		s.last = shape{status: status, ctype: ctype, length: length}
		s.lastID, s.lastTS = id, ts
		s.count++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var out []PassiveSignal
	for _, key := range order {
		s := byKey[key]
		if s.count < 2 {
			continue
		}
		var changes []string
		if s.first.status != s.last.status {
			changes = append(changes, fmt.Sprintf("status %d→%d", s.first.status, s.last.status))
		}
		if s.first.ctype != s.last.ctype {
			changes = append(changes, fmt.Sprintf("content-type %q→%q", s.first.ctype, s.last.ctype))
		}
		if s.first.length > 0 && s.last.length > 0 {
			diff := s.first.length - s.last.length
			if diff < 0 {
				diff = -diff
			}
			if diff > 64 && diff*100 > s.first.length*15 {
				changes = append(changes, fmt.Sprintf("length %d→%d", s.first.length, s.last.length))
			}
		}
		if len(changes) == 0 {
			continue
		}
		out = append(out, PassiveSignal{
			Key:      "drift|" + s.rowHost + "|" + s.method + "|" + s.tmpl,
			Kind:     "response_shape_changed",
			Severity: "medium",
			Host:     s.rowHost,
			Method:   s.method,
			Template: s.tmpl,
			Detail:   fmt.Sprintf("response shape changed: %s (%d recorded responses; earliest %s, latest %s)", strings.Join(changes, "; "), s.count, s.firstID, s.lastID),
			Count:    s.count,
			SampleID: s.lastID,
		})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}
