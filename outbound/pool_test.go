package outbound

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseVendorProxyFormats(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"proxy.example:3128", "http://proxy.example:3128"},
		{"proxy.example,3128", "http://proxy.example:3128"},
		{"proxy.example:3128:user:pass", "http://user:pass@proxy.example:3128"},
		{"proxy.example,3128,user,pass", "http://user:pass@proxy.example:3128"},
		{"user:pass@proxy.example:3128", "http://user:pass@proxy.example:3128"},
		{"socks5://user:pass@proxy.example:1080", "socks5://user:pass@proxy.example:1080"},
		{"socks4://user@proxy.example:1080", "socks4://user@proxy.example:1080"},
		{"socks4a://proxy.example:1080", "socks4a://proxy.example:1080"},
	}
	for _, c := range cases {
		urls, err := Parse(c.raw)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.raw, err)
			continue
		}
		if len(urls) != 1 || urls[0].String() != c.want {
			t.Errorf("Parse(%q) = %v, want [%s]", c.raw, urls, c.want)
		}
	}
}

func TestParseRejectsBadEntries(t *testing.T) {
	if _, err := Parse(" "); err == nil {
		t.Fatal("empty list should fail")
	}
	if _, err := Parse("ftp://a:1"); err == nil {
		t.Fatal("unsupported scheme should fail")
	}
	if _, err := Parse("http://:1"); err == nil {
		t.Fatal("missing host should fail")
	}
	urls, err := Parse("http://a:1, socks5://b:2")
	if err != nil || len(urls) != 2 {
		t.Fatalf("urls=%v err=%v", urls, err)
	}
}

// A vendor list is scheme-less and newline separated; both must be accepted and
// normalized to one comma-separated line.
func TestParseAcceptsVendorList(t *testing.T) {
	raw := "u:p@1.2.3.4:3129\nu:p@5.6.7.8:3129\n"
	urls, err := Parse(raw)
	if err != nil || len(urls) != 2 {
		t.Fatalf("urls=%v err=%v", urls, err)
	}
	if urls[0].Scheme != "http" || urls[0].Host != "1.2.3.4:3129" {
		t.Fatalf("scheme-less entry not defaulted to http: %v", urls[0])
	}
	norm, err := Normalize(raw)
	if err != nil || norm != "http://u:p@1.2.3.4:3129,http://u:p@5.6.7.8:3129" {
		t.Fatalf("normalize = %q, %v", norm, err)
	}
}

// With no sticky window Next rotates on every call and wraps around.
func TestNextRotatesWhenNotSticky(t *testing.T) {
	p, err := New("http://a:1,http://b:2", 0)
	if err != nil {
		t.Fatal(err)
	}
	first := p.Next()
	if first.Host == p.Next().Host {
		t.Fatal("expected a different upstream on the next call")
	}
	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		seen[p.Next().Host] = true
	}
	if len(seen) != 2 {
		t.Fatalf("did not cycle both upstreams: %v", seen)
	}
}

func TestStickyKeepsOneUpstream(t *testing.T) {
	p, err := New("http://a:1,http://b:2", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	first := p.Next()
	for i := 0; i < 5; i++ {
		if p.Next().Host != first.Host {
			t.Fatal("sticky pool switched early")
		}
	}
}

// A refused upstream is skipped and cooled down; the connection succeeds
// through the next one.
func TestDialSkipsFailedUpstream(t *testing.T) {
	bad := connectProxy(t, false)
	good := connectProxy(t, true)
	defer bad.Close()
	defer good.Close()
	p, err := New("http://"+good.Addr().String()+",http://"+bad.Addr().String(), 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := p.Dial(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "OK!!" {
		t.Fatalf("body=%q", buf)
	}
	p.mu.Lock()
	cooling := p.cooling("http://"+bad.Addr().String(), time.Now())
	p.mu.Unlock()
	if !cooling {
		t.Fatal("failed upstream was not cooled down")
	}
}

// connectProxy is a minimal CONNECT proxy. When honest it answers 200 and
// serves a 4-byte body; otherwise it refuses the tunnel.
func connectProxy(t *testing.T, honest bool) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				var line string
				for {
					l, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if l == "\r\n" || l == "\n" {
						break
					}
					if line == "" {
						line = l
					}
				}
				if !strings.HasPrefix(line, "CONNECT ") || !honest {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = br.ReadString('\n')
				_, _ = io.WriteString(c, "OK!!")
			}(c)
		}
	}()
	return ln
}

var _ = http.MethodConnect

func TestDialFailsFastOnSharedQuota429(t *testing.T) {
	var connections atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = io.WriteString(c, "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nProxy-Status: proxy; error=http_request_denied; details=\"bandwidth quota exceeded\"\r\n\r\n")
			}(c)
		}
	}()
	raw := strings.TrimSuffix(strings.Repeat("http://"+ln.Addr().String()+",", 5), ",")
	p, err := New(raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Dial(context.Background(), "tcp", "example.com:443")
	if !errors.Is(err, ErrUpstreamQuota) {
		t.Fatalf("first Dial error = %v, want ErrUpstreamQuota", err)
	}
	firstAttempts := connections.Load()
	if firstAttempts < 1 || firstAttempts > 3 {
		t.Fatalf("quota breaker did not fail fast: %d proxy attempts", firstAttempts)
	}
	_, err = p.Dial(context.Background(), "tcp", "example.com:443")
	if !errors.Is(err, ErrUpstreamQuota) {
		t.Fatalf("second Dial error = %v, want ErrUpstreamQuota cooldown", err)
	}
	if got := connections.Load(); got != firstAttempts {
		t.Fatalf("cooldown still dialed upstream: %d -> %d", firstAttempts, got)
	}
}

func TestDialSocks4Handshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [8]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		userid, _ := bufio.NewReader(c).ReadString(0)
		got <- strings.TrimRight(userid, "\x00") + "|" + net.IP(hdr[4:8]).String()
		_, _ = c.Write([]byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0})
	}()
	u, err := Parse("socks4://alice@" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p := &Pool{}
	conn, err := p.DialOne(context.Background(), u[0], "203.0.113.9:8080")
	if err != nil {
		t.Fatalf("DialOne socks4: %v", err)
	}
	_ = conn.Close()
	if h := <-got; h != "alice|203.0.113.9" {
		t.Fatalf("SOCKS4 request = %q", h)
	}
}

func TestRotateAdvancesAndRestartsSticky(t *testing.T) {
	p, err := New("http://a:1,http://b:2", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	first := p.Next()
	p.Rotate()
	if p.Next().Host == first.Host {
		t.Fatal("Rotate did not switch upstream")
	}
}

// Local/private targets bypass the upstream pool: an Internet proxy cannot
// reach them, and the egress proxy dials the pinned private IP directly.
func TestDialLocalTargetBypassesUpstreams(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "LOCAL")
	}()
	bad := connectProxy(t, false)
	defer bad.Close()
	p, err := New("http://"+bad.Addr().String(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := p.Dial(context.Background(), "tcp", target.Addr().String())
	if err != nil {
		t.Fatalf("local dial via pool: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read local: %v", err)
	}
	if string(buf) != "LOCAL" {
		t.Fatalf("body=%q", buf)
	}
}

func TestIsDirectTarget(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:80", "10.1.2.3:443", "192.168.1.5:8080", "172.16.0.9:80", "100.64.0.1:80", "[::1]:443", "localhost:3000", "app.internal:443", "printer.local:80", "[fd00::1]:443"} {
		if !isDirectTarget(addr) {
			t.Errorf("%s should route direct", addr)
		}
	}
	for _, addr := range []string{"8.8.8.8:443", "104.16.0.1:443", "example.com:443", "[2606:4700::1]:443"} {
		if isDirectTarget(addr) {
			t.Errorf("%s should use the upstream pool", addr)
		}
	}
}

// Every entry sharing the same stale credentials answers 407; after three
// refusals the pool fails fast with ErrUpstreamAuth and stops dialing on the
// next request instead of cycling the whole list.
func TestDialFailsFastOnSharedAuth407(t *testing.T) {
	var connections atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
			}(c)
		}
	}()
	raw := strings.TrimSuffix(strings.Repeat("http://u:p@"+ln.Addr().String()+",", 10), ",")
	p, err := New(raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Dial(context.Background(), "tcp", "example.com:443")
	if !errors.Is(err, ErrUpstreamAuth) {
		t.Fatalf("first Dial error = %v, want ErrUpstreamAuth", err)
	}
	firstAttempts := connections.Load()
	if firstAttempts < 1 || firstAttempts > 3 {
		t.Fatalf("auth breaker did not fail fast: %d attempts", firstAttempts)
	}
	_, err = p.Dial(context.Background(), "tcp", "example.com:443")
	if !errors.Is(err, ErrUpstreamAuth) {
		t.Fatalf("second Dial error = %v, want ErrUpstreamAuth cooldown", err)
	}
	if got := connections.Load(); got != firstAttempts {
		t.Fatalf("cooldown still dialed upstream: %d -> %d", firstAttempts, got)
	}
}
