package db

import (
	"database/sql"
	"errors"
	"time"
)

// AuthSession is one browser/API login session tracked for the operator UI.
type AuthSession struct {
	ID         string     `json:"id"`
	IP         string     `json:"ip"`
	UserAgent  string     `json:"user_agent"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func (d *DB) CreateAuthSession(id, ip, userAgent string, expiresAt time.Time) error {
	if d == nil || id == "" {
		return errors.New("empty session id")
	}
	// Drop expired sessions opportunistically so the table stays small.
	_, _ = d.Exec(`DELETE FROM auth_sessions WHERE expires_at < now()`)
	_, err := d.Exec(`INSERT INTO auth_sessions(id,ip,user_agent,expires_at)
VALUES($1,$2,$3,$4) ON CONFLICT (id) DO UPDATE SET ip=EXCLUDED.ip,user_agent=EXCLUDED.user_agent,expires_at=EXCLUDED.expires_at`,
		id, ip, userAgent, expiresAt)
	return err
}

func (d *DB) TouchAuthSession(id, ip, userAgent string) error {
	if d == nil || id == "" {
		return nil
	}
	_, err := d.Exec(`UPDATE auth_sessions SET last_seen_at=now(),
ip=CASE WHEN $2<>'' THEN $2 ELSE ip END,
user_agent=CASE WHEN $3<>'' THEN $3 ELSE user_agent END
WHERE id=$1 AND revoked_at IS NULL AND expires_at > now()`, id, ip, userAgent)
	return err
}

func (d *DB) AuthSessionActive(id string) (bool, error) {
	if d == nil || id == "" {
		return true, nil
	}
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM auth_sessions WHERE id=$1 AND revoked_at IS NULL AND expires_at > now())`, id).Scan(&ok)
	return ok, err
}

func (d *DB) ListAuthSessions() ([]AuthSession, error) {
	rows, err := d.Query(`SELECT id,COALESCE(ip,''),COALESCE(user_agent,''),created_at,last_seen_at,expires_at,revoked_at
FROM auth_sessions WHERE revoked_at IS NULL AND expires_at > now() ORDER BY last_seen_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuthSession
	for rows.Next() {
		var s AuthSession
		var revoked sql.NullTime
		if err := rows.Scan(&s.ID, &s.IP, &s.UserAgent, &s.CreatedAt, &s.LastSeenAt, &s.ExpiresAt, &revoked); err != nil {
			return nil, err
		}
		if revoked.Valid {
			t := revoked.Time
			s.RevokedAt = &t
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) RevokeAuthSession(id string) error {
	if d == nil || id == "" {
		return nil
	}
	_, err := d.Exec(`UPDATE auth_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	return err
}

func (d *DB) RevokeOtherAuthSessions(exceptID string) (int64, error) {
	if d == nil {
		return 0, nil
	}
	res, err := d.Exec(`UPDATE auth_sessions SET revoked_at=now() WHERE revoked_at IS NULL AND expires_at > now() AND id<>$1`, exceptID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
