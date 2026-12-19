package traffic

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
)

// decodeBody undoes a single Content-Encoding layer (gzip, deflate or br) and
// returns at most limit decoded bytes. The proxy records bodies as they crossed
// the wire, so a compressed body has to be decoded before its text can be
// indexed or matched. ok is false when the body is not encoded, the encoding is
// unsupported or stacked, or nothing decodes. A truncated or corrupt stream
// yields what decoded before the error. The output is bounded because the body
// comes from the target.
// HTTP deflate is zlib (RFC 9110); some servers send a raw deflate stream.
// RFC 1950 defines the zlib header. Peek because zlib.NewReader consumes bytes
// on failure, preventing a stream retry as raw flate.
func newDeflateReader(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	prefix, _ := br.Peek(2)
	if len(prefix) == 2 && prefix[0]&0x0f == 8 && prefix[0]>>4 <= 7 &&
		prefix[1]&0x20 == 0 && (uint16(prefix[0])<<8|uint16(prefix[1]))%31 == 0 {
		return zlib.NewReader(br)
	}
	return flate.NewReader(br), nil
}

func decodeBody(header http.Header, body []byte, limit int) (out []byte, ok bool) {
	enc := strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding")))
	if enc == "" || enc == "identity" || len(body) == 0 || strings.Contains(enc, ",") {
		return nil, false
	}
	var zr io.Reader
	switch enc {
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false
		}
		zr = gz
	case "deflate":
		// HTTP deflate is zlib (RFC 9110); some servers send a raw deflate stream.
		if z, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			zr = z
		} else {
			zr = flate.NewReader(bytes.NewReader(body))
		}
	case "br":
		zr = brotli.NewReader(bytes.NewReader(body))
	default:
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(zr, int64(limit)))
	if err != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}

// indexBody returns the full-text index text of a compressed body. ok is false
// when the body is not one decodeBody handles, and the index text spill
// computes stands. It does no locking, so callers run it before taking wmu.
func indexBody(header http.Header, body []byte) (text string, ok bool) {
	ct := header.Get("Content-Type")
	if isBinaryBody(ct, nil) {
		// A binary content type is never indexed, encoded or not.
		return "", false
	}
	dec, ok := decodeBody(header, body, maxIndexBody)
	if !ok {
		return "", false
	}
	if isBinaryBody(ct, dec) {
		return "", true
	}
	return string(dec), true
}
