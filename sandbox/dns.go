package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// DNSServer answers worker DNS queries against the same EgressPolicy as the
// HTTP/SOCKS proxy: only in-scope domains resolve, and only to permitted
// addresses. This is the enforcing resolver on the internal task network —
// workers cannot reach any other DNS server, so out-of-scope names cannot be
// resolved and DNS cannot be used as an un-audited egress path.
type DNSServer struct {
	Policy *EgressPolicy
}

const dnsTTL = 60

// ServeDNS binds UDP and TCP on addr (host:53) and answers until ctx ends.
func (s *DNSServer) ServeDNS(ctx context.Context, addr string) error {
	if s == nil || s.Policy == nil {
		return errors.New("dns: policy is required")
	}
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		udp.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		udp.Close()
		tcp.Close()
	}()
	go s.serveTCP(ctx, tcp)
	buf := make([]byte, 1500)
	for {
		n, client, err := udp.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			resp := s.answer(ctx, q)
			if resp != nil {
				_, _ = udp.WriteTo(resp, client)
			}
		}()
	}
}

func (s *DNSServer) serveTCP(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var lb [2]byte
			if _, err := readFull(c, lb[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lb[:]))
			if n <= 0 || n > 4096 {
				return
			}
			q := make([]byte, n)
			if _, err := readFull(c, q); err != nil {
				return
			}
			resp := s.answer(ctx, q)
			if resp == nil {
				return
			}
			out := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
			copy(out[2:], resp)
			_, _ = c.Write(out)
		}(conn)
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := c.Read(b[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// answer builds a DNS response for one raw query. It returns nil for a query
// too malformed to answer.
func (s *DNSServer) answer(ctx context.Context, q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	name, qtype, ok := parseQuestion(q)
	if !ok || name == "" {
		return dnsError(q, 5) // REFUSED
	}
	// Policy resolution doubles as the allowlist check: only scope domains
	// resolve. Keep the context short; a slow lookup fails the answer, not the run.
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := s.Policy.resolveAllowed(cctx, name)
	if err != nil {
		if isDeniedError(err) {
			return dnsError(q, 5) // REFUSED for out-of-scope
		}
		return dnsError(q, 2) // SERVFAIL
	}
	if qtype != 1 && qtype != 255 { // A or ANY; AAAA stays empty (IPv6 not dialed)
		return dnsReply(q, nil)
	}
	var v4 []netip.Addr
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a)
		}
	}
	return dnsReply(q, v4)
}

func isDeniedError(err error) bool {
	return strings.HasPrefix(err.Error(), "egress denied")
}

// parseQuestion extracts the first QNAME and QTYPE. Case preserved as sent.
func parseQuestion(q []byte) (string, uint16, bool) {
	qd := binary.BigEndian.Uint16(q[4:6])
	if qd < 1 {
		return "", 0, false
	}
	off := 12
	var labels []string
	for {
		if off >= len(q) {
			return "", 0, false
		}
		l := int(q[off])
		off++
		if l == 0 {
			break
		}
		if l > 63 || off+l > len(q) {
			return "", 0, false
		}
		labels = append(labels, string(q[off:off+l]))
		off += l
	}
	if off+4 > len(q) {
		return "", 0, false
	}
	qtype := binary.BigEndian.Uint16(q[off : off+2])
	return strings.Join(labels, "."), qtype, true
}

func dnsError(q []byte, rcode int) []byte {
	resp := make([]byte, 12)
	copy(resp[:2], q[:2])
	flags := uint16(0x8180) | uint16(rcode&0xf)
	// Preserve RD from query.
	flags |= binary.BigEndian.Uint16(q[2:4]) & 0x0100
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], binary.BigEndian.Uint16(q[4:6])) // QDCOUNT
	return resp
}

func dnsReply(q []byte, addrs []netip.Addr) []byte {
	// Keep the question section verbatim from the request.
	qd := binary.BigEndian.Uint16(q[4:6])
	end := len(q)
	if qd > 0 {
		// question ends after QNAME + 4 bytes; locate it
		off := 12
		for off < len(q) {
			l := int(q[off])
			off++
			if l == 0 {
				off += 4
				break
			}
			off += l
		}
		if off <= len(q) {
			end = off
		}
	}
	resp := make([]byte, end)
	copy(resp, q[:end])
	flags := uint16(0x8180) | (binary.BigEndian.Uint16(q[2:4]) & 0x0100)
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], qd)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(addrs)))
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	for _, a := range addrs {
		ip := a.As4()
		rr := make([]byte, 16)
		// 0xC00C points at the question name at offset 12
		rr[0], rr[1] = 0xC0, 0x0C
		binary.BigEndian.PutUint16(rr[2:4], 1) // TYPE A
		binary.BigEndian.PutUint16(rr[4:6], 1) // CLASS IN
		binary.BigEndian.PutUint32(rr[6:10], dnsTTL)
		binary.BigEndian.PutUint16(rr[10:12], 4) // RDLENGTH
		copy(rr[12:16], ip[:])
		resp = append(resp, rr...)
	}
	return resp
}
