// Package outbound dials targets through a rotating pool of upstream proxies.
//
// A pool holds an ordered list of proxy URLs. It keeps the current upstream
// sticky for a short window (so one page load or login flow keeps one source IP)
// and otherwise advances to the next on every new connection; a failed upstream
// is skipped and cooled down. This is the source-IP rotation used when a target
// firewall blocks the VPS address.
package outbound

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FailCooldown is how long a failed upstream is skipped.
const FailCooldown = 60 * time.Second

// maxUpstreamAttempts bounds one Dial so a large dead or misconfigured pool
// cannot burn the caller's whole timeout; remaining entries rotate in on the
// next request.
const maxUpstreamAttempts = 6

// poolDownCooldown is how long the whole pool fails fast after exhausting an
// attempt pass, so repeated requests do not redo the same dead handshakes.
const poolDownCooldown = 15 * time.Second

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// ErrUpstreamQuota marks an upstream proxy refusing CONNECT because its
// bandwidth/request quota is exhausted (HTTP 429 / Proxy-Status quota).
var ErrUpstreamQuota = errors.New("upstream proxy quota exceeded")

// ErrUpstreamAuth marks an upstream proxy refusing CONNECT with 407; every
// entry sharing the vendor credentials fails the same way.
var ErrUpstreamAuth = errors.New("upstream proxy authentication failed")

type quotaError struct {
	status     string
	retryAfter time.Duration
}

func (e *quotaError) Error() string {
	msg := "upstream proxy rate limited: " + e.status
	if e.retryAfter > 0 {
		msg += fmt.Sprintf(" (retry after %s)", e.retryAfter)
	}
	return msg
}
func (e *quotaError) Unwrap() error { return ErrUpstreamQuota }

// Pool is a concurrency-safe rotating upstream list. It is safe to share across
// goroutines; only the index and cooldowns mutate.
type Pool struct {
	mu         sync.Mutex
	urls       []*url.URL
	next       int
	sticky     time.Duration
	stickyTil  time.Time
	failUntil  map[string]time.Time
	quotaUntil time.Time
	downUntil  time.Time
	downErr    error
	dialer     *net.Dialer
}

// Parse accepts the common vendor formats, separated by newline, semicolon,
// or comma when the chunk is a proxy list:
//
//	domain:port                  domain,port
//	domain:port:login:pass       domain,port,login,pass
//	login:pass@domain:port       http://login:pass@domain:port
//	http://... / socks4://... / socks4a://... / socks5://... (explicit scheme preserved)
//
// Scheme-less entries default to http://. An empty input is an error.
func Parse(raw string) ([]*url.URL, error) {
	var out []*url.URL
	for _, chunk := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' || r == ';' }) {
		chunk = strings.TrimSpace(chunk)
		if chunk == "" {
			continue
		}
		for _, part := range splitProxyChunk(chunk) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			u, err := parseProxyEntry(part)
			if err != nil {
				return nil, err
			}
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty proxy list")
	}
	return out, nil
}

func splitProxyChunk(chunk string) []string {
	if !strings.Contains(chunk, ",") {
		return []string{chunk}
	}
	// Comma is both a list separator and the delimiter in vendor rows like
	// host,port,login,pass. Only treat a chunk as one row when its fields match
	// that shape; otherwise split it as a proxy list.
	fields := strings.Split(chunk, ",")
	if len(fields) == 2 && looksPort(strings.TrimSpace(fields[1])) {
		return []string{chunk}
	}
	if len(fields) == 4 && looksPort(strings.TrimSpace(fields[1])) {
		return []string{chunk}
	}
	return strings.Split(chunk, ",")
}

func looksPort(raw string) bool {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	return err == nil && n > 0 && n <= 65535
}

func parseProxyEntry(part string) (*url.URL, error) {
	raw := part
	if strings.Contains(part, "://") {
		u, err := validateParsedProxy(part)
		if err != nil {
			return nil, fmt.Errorf("parse proxy %q: %w", raw, err)
		}
		return u, nil
	}
	// login:pass@host:port or user:pass@host (no explicit scheme).
	if at := strings.LastIndex(part, "@"); at > 0 {
		part = "http://" + part
		u, err := validateParsedProxy(part)
		if err != nil {
			return nil, fmt.Errorf("parse proxy %q: %w", raw, err)
		}
		return u, nil
	}
	// host,port,login,pass / host,port
	if strings.Contains(part, ",") {
		fields := strings.Split(part, ",")
		switch {
		case len(fields) == 2 && looksPort(fields[1]):
			part = buildProxyURL(fields[0], fields[1], "", "")
		case len(fields) == 4 && looksPort(fields[1]):
			part = buildProxyURL(fields[0], fields[1], fields[2], fields[3])
		default:
			return nil, fmt.Errorf("parse proxy %q: invalid comma format", raw)
		}
		u, err := validateParsedProxy(part)
		if err != nil {
			return nil, fmt.Errorf("parse proxy %q: %w", raw, err)
		}
		return u, nil
	}
	// host:port:login:pass / host:port
	parts := strings.Split(part, ":")
	switch {
	case len(parts) == 2 && looksPort(parts[1]):
		part = buildProxyURL(parts[0], parts[1], "", "")
	case len(parts) == 4 && looksPort(parts[1]):
		part = buildProxyURL(parts[0], parts[1], parts[2], parts[3])
	default:
		part = "http://" + strings.TrimPrefix(part, "//")
	}
	u, err := validateParsedProxy(part)
	if err != nil {
		return nil, fmt.Errorf("parse proxy %q: %w", raw, err)
	}
	return u, nil
}

func buildProxyURL(host, port, user, pass string) string {
	u := &url.URL{Scheme: "http", Host: net.JoinHostPort(strings.TrimSpace(host), strings.TrimSpace(port))}
	if user != "" || pass != "" {
		u.User = url.UserPassword(strings.TrimSpace(user), strings.TrimSpace(pass))
	}
	return u.String()
}

func validateParsedProxy(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "http", "https", "socks4", "socks4a", "socks5":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (use http, https, socks4, socks4a, or socks5)", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("proxy %q is missing a host", raw)
	}
	return u, nil
}

// Normalize parses raw and returns the canonical comma-separated form, so a
// newline-pasted list can be stored in one setting value.
func Normalize(raw string) (string, error) {
	urls, err := Parse(raw)
	if err != nil {
		return "", err
	}
	parts := make([]string, len(urls))
	for i, u := range urls {
		parts[i] = u.String()
	}
	return strings.Join(parts, ","), nil
}

// New builds a pool. sticky is how long one upstream stays selected before the
// pool advances on its own (0 = advance per connection).
func New(raw string, sticky time.Duration) (*Pool, error) {
	urls, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	return &Pool{urls: urls, sticky: sticky, failUntil: map[string]time.Time{},
		dialer: &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}}, nil
}

// Len reports how many upstreams the pool holds.
func (p *Pool) Len() int { return len(p.urls) }

// Next returns the current upstream, rotating first when the sticky window
// expired or the current one is cooling down. Never nil while len>0.
func (p *Pool) Next() *url.URL {
	if p == nil || len(p.urls) == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.sticky <= 0 || !now.Before(p.stickyTil) || p.cooling(p.urlKey(p.urls[p.next]), now) {
		for i := 0; i < len(p.urls); i++ {
			p.next = (p.next + 1) % len(p.urls)
			if !p.cooling(p.urlKey(p.urls[p.next]), now) {
				break
			}
		}
		p.stickyTil = now.Add(p.sticky)
	}
	return p.urls[p.next]
}

func (p *Pool) urlKey(u *url.URL) string { return u.Scheme + "://" + u.Host }

func (p *Pool) cooling(key string, now time.Time) bool {
	until, ok := p.failUntil[key]
	return ok && now.Before(until)
}

func (p *Pool) markFailed(u *url.URL) {
	p.mu.Lock()
	p.failUntil[p.urlKey(u)] = time.Now().Add(FailCooldown)
	p.stickyTil = time.Time{}
	p.mu.Unlock()
}

// Rotate advances to the next non-cooled upstream immediately and restarts the
// sticky window. Called when the target keeps answering 403/429/503, where the
// connection itself succeeded but the IP is being refused.
func (p *Pool) Rotate() {
	if p == nil || len(p.urls) < 2 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	from := p.urls[p.next]
	for i := 0; i < len(p.urls); i++ {
		p.next = (p.next + 1) % len(p.urls)
		if !p.cooling(p.urlKey(p.urls[p.next]), now) {
			break
		}
	}
	p.stickyTil = now.Add(p.sticky)
	log.Printf("[outbound] rotate upstream %s -> %s after a blocked response (%d in pool)", p.urlKey(from), p.urlKey(p.urls[p.next]), len(p.urls))
}

// isDirectTarget reports whether addr is a local/private destination that no
// Internet upstream proxy can reach. Such targets bypass the pool and are
// dialed directly from the egress proxy, while public targets keep rotating
// through the configured upstreams.
func isDirectTarget(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".lan") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		(ip.Is4() && cgnatPrefix.Contains(ip))
}

// Dial opens one TCP connection to addr through the pool. Local/private targets
// go direct; public targets try at most maxUpstreamAttempts upstreams, cooling
// a failed one down and tripping a short pool breaker when the pass exhausts.
func (p *Pool) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if p == nil || len(p.urls) == 0 || isDirectTarget(addr) {
		return p.dialer.DialContext(ctx, network, addr)
	}
	p.mu.Lock()
	if until := p.quotaUntil; time.Now().Before(until) {
		retry := time.Until(until)
		p.mu.Unlock()
		return nil, &quotaError{status: "pool quota cooldown", retryAfter: retry}
	}
	if until := p.downUntil; time.Now().Before(until) {
		err := p.downErr
		p.mu.Unlock()
		if err == nil {
			err = errors.New("upstream proxy pool cooling down")
		}
		return nil, err
	}
	p.mu.Unlock()

	var lastErr error
	quotaHits, authHits, attempts := 0, 0, 0
	limit := len(p.urls)
	if limit > maxUpstreamAttempts {
		limit = maxUpstreamAttempts
	}
	for attempts < limit {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		u := p.Next()
		attempts++
		conn, err := p.dialOne(ctx, u, addr)
		if err == nil {
			p.mu.Lock()
			p.quotaUntil = time.Time{} // a successful upstream clears the pool breaker
			p.downUntil = time.Time{}
			p.downErr = nil
			p.mu.Unlock()
			return conn, nil
		}
		lastErr = err
		p.markFailed(u)
		if errors.Is(err, ErrUpstreamAuth) {
			authHits++
			// Vendor pools share one credential set; a handful of 407s means the
			// whole pool is stale. Fail fast with an actionable error instead of
			// handshaking every entry on every request.
			if authHits >= 3 {
				fatal := fmt.Errorf("upstream proxy authentication failed (407); update the global proxy credentials: %w", err)
				p.mu.Lock()
				p.downUntil = time.Now().Add(FailCooldown)
				p.downErr = fatal
				p.mu.Unlock()
				return nil, fatal
			}
		}
		var qe *quotaError
		if errors.As(err, &qe) {
			quotaHits++
			// All endpoints of a vendor pool share the same quota in practice.
			// After a few consecutive quota refusals, stop trying all 100 and
			// fail fast until Retry-After, so every worker request does not
			// burn 100 handshakes and time out.
			if quotaHits >= 3 {
				retry := qe.retryAfter
				if retry <= 0 {
					retry = 120 * time.Second
				}
				if retry > 10*time.Minute {
					retry = 10 * time.Minute
				}
				p.mu.Lock()
				p.quotaUntil = time.Now().Add(retry)
				p.mu.Unlock()
				return nil, fmt.Errorf("upstream proxy pool paused for %s: %w", retry, err)
			}
		}
	}
	fatal := fmt.Errorf("all upstream proxies failed after %d attempts: %w", attempts, lastErr)
	p.mu.Lock()
	p.downUntil = time.Now().Add(poolDownCooldown)
	p.downErr = fatal
	p.mu.Unlock()
	return nil, fatal
}

// DialOne opens one connection to addr through exactly this upstream, for
// per-entry testing. Safe on a zero Pool.
func (p *Pool) DialOne(ctx context.Context, u *url.URL, addr string) (net.Conn, error) {
	if p.dialer == nil {
		p.dialer = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	}
	return p.dialOne(ctx, u, addr)
}

func (p *Pool) dialOne(ctx context.Context, u *url.URL, addr string) (net.Conn, error) {
	proxyAddr := u.Host
	if u.Port() == "" {
		proxyAddr = net.JoinHostPort(u.Hostname(), defaultPort(u.Scheme))
	}
	conn, err := p.dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	// Bound the CONNECT/SOCKS handshake too: a proxy that accepts TCP but never
	// answers must not hang a worker until the caller's whole budget expires.
	handshakeDeadline := time.Now().Add(10 * time.Second)
	if d, has := ctx.Deadline(); has && d.Before(handshakeDeadline) {
		handshakeDeadline = d
	}
	_ = conn.SetDeadline(handshakeDeadline)
	if u.Scheme == "socks5" {
		if err := socks5Handshake(conn, u, addr); err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		ok = true
		return conn, nil
	}
	if u.Scheme == "socks4" || u.Scheme == "socks4a" {
		if err := socks4Handshake(conn, u, addr, u.Scheme == "socks4a"); err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		ok = true
		return conn, nil
	}
	if err := httpConnect(conn, u, addr); err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

func proxyAuth(u *url.URL) (string, bool) {
	if u.User == nil {
		return "", false
	}
	pass, _ := u.User.Password()
	return u.User.Username() + ":" + pass, true
}

func httpConnect(conn net.Conn, u *url.URL, addr string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if auth, ok := proxyAuth(u); ok {
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", base64.StdEncoding.EncodeToString([]byte(auth)))
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(resp, " 200 ") {
		status := strings.TrimSpace(resp)
		if strings.Contains(status, " 407 ") {
			return fmt.Errorf("%w: %s", ErrUpstreamAuth, status)
		}
		quota := strings.Contains(status, " 429 ")
		var retryAfter time.Duration
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil || line == "\r\n" || line == "\n" {
				break
			}
			lower := strings.ToLower(line)
			if strings.Contains(lower, "bandwidth quota exceeded") || strings.Contains(lower, "quota exceeded") {
				quota = true
			}
			if strings.HasPrefix(lower, "retry-after:") {
				if secs, perr := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(lower, "retry-after:"))); perr == nil && secs > 0 {
					retryAfter = time.Duration(secs) * time.Second
				}
			}
		}
		if quota {
			return &quotaError{status: status, retryAfter: retryAfter}
		}
		return fmt.Errorf("proxy CONNECT refused: %s", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" || line == "\n" {
			return nil
		}
	}
}

// socks4Handshake sends a SOCKS4 CONNECT request. socks4a allows a hostname in
// place of the IPv4 destination (the proxy resolves it); regular socks4 expects
// an IPv4 target. Only the userid field exists in SOCKS4 (password is ignored).
func socks4Handshake(conn net.Conn, u *url.URL, addr string, allowDomain bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid SOCKS4 target port %q", portStr)
	}
	var userid string
	if u.User != nil {
		userid = u.User.Username()
	}
	ip := net.ParseIP(host)
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		} else {
			return errors.New("SOCKS4 does not support IPv6 targets")
		}
	} else if !allowDomain {
		return fmt.Errorf("SOCKS4 requires an IPv4 target host, got %q (use socks4a:// for hostnames)", host)
	}
	req := []byte{0x04, 0x01, byte(port >> 8), byte(port)}
	if ip != nil {
		req = append(req, ip...)
	} else {
		req = append(req, 0, 0, 0, 1) // SOCKS4a: destination host follows userid
	}
	req = append(req, []byte(userid)...)
	req = append(req, 0)
	if ip == nil {
		req = append(req, []byte(host)...)
		req = append(req, 0)
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x00 {
		return errors.New("invalid SOCKS4 response")
	}
	if resp[1] != 0x5a {
		return fmt.Errorf("SOCKS4 CONNECT failed with code 0x%02x", resp[1])
	}
	return nil
}

func socks5Handshake(conn net.Conn, u *url.URL, addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return err
	}
	_, hasAuth := proxyAuth(u)
	if hasAuth {
		if _, err := conn.Write([]byte{5, 2, 0, 2}); err != nil {
			return err
		}
	} else if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if buf[0] != 5 {
		return errors.New("not a SOCKS5 proxy")
	}
	if buf[1] == 2 {
		auth, _ := proxyAuth(u)
		user, pass, _ := strings.Cut(auth, ":")
		req := []byte{1, byte(len(user))}
		req = append(req, user...)
		req = append(req, byte(len(pass)))
		req = append(req, pass...)
		if _, err := conn.Write(req); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, buf); err != nil {
			return err
		}
		if buf[1] != 0 {
			return errors.New("SOCKS5 auth rejected")
		}
	} else if buf[1] != 0 {
		return errors.New("SOCKS5: no acceptable auth method")
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 1)
			req = append(req, ip4...)
		} else {
			req = append(req, 4)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("SOCKS5 host too long")
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	if hdr[1] != 0 {
		return fmt.Errorf("SOCKS5 connect failed with code %d", hdr[1])
	}
	switch hdr[3] {
	case 1:
		_, err = io.CopyN(io.Discard, conn, 4+2)
	case 4:
		_, err = io.CopyN(io.Discard, conn, 16+2)
	case 3:
		l := make([]byte, 1)
		if _, err = io.ReadFull(conn, l); err == nil {
			_, err = io.CopyN(io.Discard, conn, int64(l[0])+2)
		}
	}
	return err
}
