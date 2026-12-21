package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/outbound"
	xproxy "golang.org/x/net/proxy"
)

// DialFunc is the dial signature used by the raw wire tools and proxy helpers.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ProxyDialer returns a dialer that opens only the address it receives through
// raw. Callers resolve and approve the target first, then pass the resulting IP
// address here; HTTP proxies therefore receive CONNECT for that pinned address
// instead of resolving the target name themselves.
func ProxyDialer(raw string) (DialFunc, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
	if len(parts) > 1 {
		pool, err := outbound.New(raw, 0)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return pool.Dial(ctx, network, addr)
		}, nil
	}
	u, err := ValidateProxyURL(raw)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialUpstreamProxy(ctx, u, network, addr)
	}, nil
}

func dialUpstreamProxy(ctx context.Context, u *url.URL, network, addr string) (net.Conn, error) {
	if u.Scheme == "socks5" {
		var auth *xproxy.Auth
		if u.User != nil {
			pass, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: pass}
		}
		d, err := xproxy.SOCKS5("tcp", u.Host, auth, xproxy.Direct)
		if err != nil {
			return nil, errors.New("global egress proxy: " + err.Error())
		}
		return d.(xproxy.ContextDialer).DialContext(ctx, network, addr)
	}
	if u.Scheme == "socks4" || u.Scheme == "socks4a" {
		return dialSOCKS4(ctx, u, addr, u.Scheme == "socks4a")
	}
	var d net.Dialer
	return dialHTTPUpstreamProxy(ctx, u, addr, d.DialContext)
}

func dialSOCKS4(ctx context.Context, u *url.URL, addr string, allowDomain bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errors.New("global egress proxy: " + err.Error())
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("global egress proxy: invalid target port")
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
			return nil, errors.New("global egress proxy: SOCKS4 does not support IPv6 targets")
		}
	} else if !allowDomain {
		return nil, fmt.Errorf("global egress proxy: SOCKS4 requires IPv4 target, got %q", host)
	}
	proxyAddr := u.Host
	if u.Port() == "" {
		proxyAddr = net.JoinHostPort(u.Hostname(), "1080")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, errors.New("global egress proxy: cannot connect")
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	if dl, has := ctx.Deadline(); has && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	req := []byte{0x04, 0x01, byte(port >> 8), byte(port)}
	if ip != nil {
		req = append(req, ip...)
	} else {
		req = append(req, 0, 0, 0, 1)
	}
	req = append(req, []byte(userid)...)
	req = append(req, 0)
	if ip == nil {
		req = append(req, []byte(host)...)
		req = append(req, 0)
	}
	if _, err := conn.Write(req); err != nil {
		return nil, errors.New("global egress proxy: SOCKS4 request failed")
	}
	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return nil, errors.New("global egress proxy: SOCKS4 response failed")
	}
	if resp[0] != 0x00 || resp[1] != 0x5a {
		return nil, fmt.Errorf("global egress proxy: SOCKS4 CONNECT failed with code 0x%02x", resp[1])
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}

func dialHTTPUpstreamProxy(ctx context.Context, u *url.URL, addr string, connect DialFunc) (net.Conn, error) {
	conn, err := connect(ctx, "tcp", u.Host)
	if err != nil {
		return nil, errors.New("global egress proxy: cannot connect")
	}
	rawConn := conn
	defer context.AfterFunc(ctx, func() { _ = rawConn.Close() })()
	if u.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true})
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, errors.New("global egress proxy: TLS handshake failed")
		}
		conn = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u.User != nil {
		pass, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)))
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, errors.New("global egress proxy: CONNECT failed")
	}
	br := bufio.NewReaderSize(oneByteReader{conn}, 1)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, errors.New("global egress proxy: CONNECT failed")
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, errors.New("global egress proxy: CONNECT refused with status " + strconv.Itoa(resp.StatusCode))
	}
	return conn, nil
}

// oneByteReader hands out one byte per Read, so a bufio.Reader on top of it
// never holds bytes past the ones it has returned.
type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}
