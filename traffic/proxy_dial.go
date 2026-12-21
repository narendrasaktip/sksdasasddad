package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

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
	var d net.Dialer
	return dialHTTPUpstreamProxy(ctx, u, addr, d.DialContext)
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
