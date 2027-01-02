package utils

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// JSONApplication for Content-Type headers
const JSONApplication string = "application/json"

// OctetStream for Content-Type headers
const OctetStream string = "application/octet-stream"

// JSONApplicationUTF8 for Content-Type headers, UTF charset
const JSONApplicationUTF8 string = JSONApplication + "; charset=UTF-8"

// TextPlain for Content-Type headers
const TextPlain string = "text/plain"

// TextPlainUTF8 for Content-Type headers, UTF charset
const TextPlainUTF8 string = TextPlain + "; charset=UTF-8"

// KeepAlive for Connection headers
const KeepAlive string = "Keep-Alive"

// ContentType for header key
const ContentType string = "Content-Type"

// ContentDescription for header key
const ContentDescription string = "Content-Description"

// ContentDisposition for header key
const ContentDisposition string = "Content-Disposition"

// ContentLength for header key
const ContentLength string = "Content-Length"

// Connection for header key
const Connection string = "Connection"

// Expires for header key
const Expires string = "Expires"

// CacheControl for header key
const CacheControl string = "Cache-Control"

// CacheControlMustRevalidate for header key
const CacheControlMustRevalidate string = "must-revalidate, post-check=0, pre-check=0"

// Pragma for header key
const Pragma string = "Pragma"

// PragmaPublic for header key
const PragmaPublic string = "public"

// ContentTransferEncoding for header key
const ContentTransferEncoding string = "Content-Transfer-Encoding"

// TransferEncodingBinary for header key
const TransferEncodingBinary string = "binary"

// UserAgent for header key
const UserAgent string = "User-Agent"

// XRealIP for header key
const XRealIP string = "X-Real-IP"

const XForwardedFor string = "X-Forwarded-For"

// Authorization for header key
const Authorization string = "Authorization"

// OsctrlUserAgent for customized User-Agent
const OsctrlUserAgent string = "osctrl-http-client/1.1"

// AcceptsJSON reports whether the request's Accept header signals JSON.
// Used by the auth middleware to choose between 401 JSON (for SPA/XHR
// clients) and 302 redirect (for browser navigation).
func AcceptsJSON(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(strings.ToLower(accept), "application/json")
}

// SendRequest - Helper function to send HTTP requests
func SendRequest(reqType, reqURL string, params io.Reader, headers map[string]string) (int, []byte, error) {
	u, err := url.Parse(reqURL)
	if err != nil {
		return 0, nil, fmt.Errorf("invalid url: %w", err)
	}
	client := &http.Client{}
	if u.Scheme == "https" {
		certPool, err := x509.SystemCertPool()
		if err != nil {
			return 0, nil, fmt.Errorf("error loading x509 certificate pool: %w", err)
		}
		tlsCfg := &tls.Config{RootCAs: certPool}
		client.Transport = &http.Transport{TLSClientConfig: tlsCfg}
	}
	req, err := http.NewRequest(reqType, reqURL, params)
	if err != nil {
		return 0, []byte("Cound not prepare request"), err
	}
	// Set custom User-Agent
	req.Header.Set(UserAgent, OsctrlUserAgent)
	// Prepare headers
	for key, value := range headers {
		req.Header.Add(key, value)
	}
	// Send request
	resp, err := client.Do(req)
	if err != nil {
		return 0, []byte("Error sending request"), err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Err(err).Msg("Failed to close body")
		}
	}()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, []byte("Can not read response"), err
	}
	return resp.StatusCode, bodyBytes, nil
}

// DebugHTTP - Helper for debugging purposes and dump a full HTTP request
func DebugHTTP(r *http.Request, showBody bool) string {
	var debug string
	debug = fmt.Sprintf("%s\n", "---------------- request")
	requestDump, err := httputil.DumpRequest(r, showBody)
	if err != nil {
		log.Err(err).Msg("error while dumprequest")
	}
	debug += fmt.Sprintf("%s\n", string(requestDump))
	if !showBody {
		debug += fmt.Sprintf("%s\n", "---------------- No Body")
	}
	debug += fmt.Sprintf("%s\n", "---------------- end")
	return debug
}

// DebugHTTPDump - Helper for debugging purposes and dump a full HTTP request
func DebugHTTPDump(l *zerolog.Logger, r *http.Request, showBody bool) {
	l.Log().Msg(DebugHTTP(r, showBody))
}

// DebugHTTPDumpWithBody is the variant to use when the request body has
// already been read into memory (for example by the handler's readBody).
// It re-wraps the already-buffered bytes onto r.Body so the existing
// httputil-based dump (DebugHTTP) can serialize the full request without
// re-reading the original stream. This is the helper to call on hot paths
// where a host filter decides, after the body has been parsed, whether
// paying the dump cost is worth it — the non-matching path never calls
// it, and the matching path only re-serializes the bytes it already has.
//
// r.Body is mutated as a side effect; callers must not read r.Body again
// after this (handlers use the buffered []byte they already have).
func DebugHTTPDumpWithBody(l *zerolog.Logger, r *http.Request, body []byte, showBody bool) {
	if body != nil {
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	DebugHTTPDump(l, r, showBody)
}

// trustedProxies is the global set of CIDRs whose X-Real-IP /
// X-Forwarded-For headers GetIP is allowed to honor. When empty (the
// safe default), GetIP returns the connection's RemoteAddr IP verbatim
// and ignores any forwarding headers — preventing an anonymous internet
// attacker from rotating headers to defeat rate-limits or poison the
// audit log. Operators wire trusted proxies at startup via
// SetTrustedProxies; once set, GetIP only consults forwarding headers
// when the connecting peer falls inside one of the configured CIDRs.
var (
	trustedProxiesMu sync.RWMutex
	trustedProxies   []*net.IPNet
)

// SetTrustedProxies configures the CIDR allowlist for forwarding-header
// trust. Pass an empty slice (or call with no args) to revert to the
// safe-by-default "ignore forwarding headers" posture. Each CIDR string
// must parse via net.ParseCIDR; invalid entries are logged and skipped.
func SetTrustedProxies(cidrs []string) {
	parsed := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			log.Warn().Str("cidr", c).Err(err).Msg("trusted-proxies: invalid CIDR, skipping")
			continue
		}
		parsed = append(parsed, n)
	}
	trustedProxiesMu.Lock()
	trustedProxies = parsed
	trustedProxiesMu.Unlock()
}

// isTrustedProxy reports whether ip sits inside any configured
// trusted-proxy CIDR.
func isTrustedProxy(ip net.IP) bool {
	trustedProxiesMu.RLock()
	defer trustedProxiesMu.RUnlock()
	for _, n := range trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// remoteIP returns the connecting peer's IP (no port). Falls back to
// RemoteAddr-as-is when SplitHostPort fails (rare; some net/http test
// machinery omits the port).
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// parseHop parses one forwarding-header address: an IP, optionally with a
// port (Azure Application Gateway appends ip:port) and with IPv6 optionally
// in brackets. It returns nil for anything else.
func parseHop(s string) net.IP {
	s = strings.TrimSpace(s)
	// Not net.SplitHostPort: it accepts any text as the port.
	if ap, err := netip.ParseAddrPort(s); err == nil {
		s = ap.Addr().String()
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	return net.ParseIP(s)
}

// GetIP returns the client IP for r, for rate-limit keys and audit logs.
//
// Forwarding headers count only when the connecting peer is a configured
// trusted proxy; otherwise the result is the peer's own address. Behind a
// trusted proxy it is the right-most X-Forwarded-For hop that is not a
// trusted proxy: the address the trusted edge saw connect. Proxies append to
// that header, so anything a client forges sits further left and is never
// reached. Without X-Forwarded-For, X-Real-IP is used.
//
// A client can still reach us with a forged header that its proxy passed
// through. Whenever the headers are malformed or contradict each other, GetIP
// returns the proxy's address, so a forger gets the proxy's shared rate limit
// instead of a new one. It cannot detect a proxy that sets neither header and
// passes both through: such a proxy must not be listed as trusted.
func GetIP(r *http.Request) string {
	peer := remoteIP(r)
	if ip := net.ParseIP(peer); ip == nil || !isTrustedProxy(ip) {
		return peer
	}
	// Join every header line: some proxies (HAProxy) add their own line after
	// the client's. Two X-Real-IP lines then fail to parse, as they should.
	xff := strings.Join(r.Header.Values(XForwardedFor), ",")
	realIP := strings.Join(r.Header.Values(XRealIP), ",")
	realAddr := parseHop(realIP)
	if xff == "" {
		if realAddr == nil {
			return peer
		}
		return realAddr.String()
	}
	hops := strings.Split(xff, ",")
	// X-Real-IP, when present, must name one of the hops walked. If not, one
	// of the two headers came from the client.
	realSeen := realIP == ""
	var client net.IP
	for i := len(hops) - 1; i >= 0; i-- {
		ip := parseHop(hops[i])
		if ip == nil {
			return peer
		}
		realSeen = realSeen || ip.Equal(realAddr)
		if !isTrustedProxy(ip) {
			client = ip
			break
		}
		// Every hop so far is trusted: keep the right-most, the only one
		// the peer itself vouches for.
		if client == nil {
			client = ip
		}
	}
	if !realSeen {
		return peer
	}
	return client.String()
}

// HTTPResponse - Helper to send HTTP response
func HTTPResponse(w http.ResponseWriter, cType string, code int, data interface{}) {
	if cType != "" {
		w.Header().Set(ContentType, cType)
	}
	// Serialize if is not a []byte
	var content []byte
	if x, ok := data.([]byte); ok {
		content = x
	} else {
		var err error
		content, err = json.Marshal(data)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			errStr := "error serializing response"
			log.Err(err).Msg(errStr)
			content = []byte(errStr)
		}
	}
	w.WriteHeader(code)
	_, _ = w.Write(content)
}

// HTTPDownload - Helper to send HTTP response with a file
func HTTPDownload(w http.ResponseWriter, description, filename string, filesize int64) {
	w.Header().Set(ContentDescription, description)
	w.Header().Set(ContentType, OctetStream)
	w.Header().Set(ContentDisposition, "attachment; filename="+filename)
	w.Header().Set(ContentTransferEncoding, TransferEncodingBinary)
	w.Header().Set(Connection, KeepAlive)
	w.Header().Set(Expires, "0")
	w.Header().Set(CacheControl, CacheControlMustRevalidate)
	w.Header().Set(Pragma, PragmaPublic)
	w.Header().Set(ContentLength, strconv.FormatInt(filesize, 10))
}
