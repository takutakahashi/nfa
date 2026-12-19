package networkfilter

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// ProxyPort is the port the forward proxy listens on.
	ProxyPort = 3128

	// ControlPort is the port the control server listens on (localhost only).
	ControlPort = 3129

	dialTimeout = 10 * time.Second
)

var passthroughFilter = &Filter{}

// domainLog records unique domains that the proxy has allowed or denied.
type domainLog struct {
	mu      sync.RWMutex
	allowed map[string]struct{}
	denied  map[string]struct{}
}

func newDomainLog() domainLog {
	return domainLog{
		allowed: make(map[string]struct{}),
		denied:  make(map[string]struct{}),
	}
}

func (d *domainLog) record(host string, result FilterResult) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if result == FilterResultBlocked {
		d.denied[host] = struct{}{}
	} else {
		d.allowed[host] = struct{}{}
	}
}

func (d *domainLog) snapshot() (allowed, denied []string) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	allowed = make([]string, 0, len(d.allowed))
	for h := range d.allowed {
		allowed = append(allowed, h)
	}
	denied = make([]string, 0, len(d.denied))
	for h := range d.denied {
		denied = append(denied, h)
	}
	return
}

// Proxy is a forward proxy that enforces a domain filter.
// It handles HTTP CONNECT tunnels, HTTP forward requests, and transparent TCP
// (iptables-redirected port 80/443) on a single port.
type Proxy struct {
	configuredFilter atomic.Pointer[Filter]
	activeFilter     atomic.Pointer[Filter]
	policyActive     atomic.Bool
	log              domainLog
	upstreamProxy    *url.URL
	canaryDomain     string
}

// SetCanaryDomain configures a synthetic destination that is answered locally
// after the active policy has classified it. It does not alter policy results.
func (p *Proxy) SetCanaryDomain(domain string) {
	p.canaryDomain = normalizeHost(domain)
}

func (p *Proxy) isCanary(host string) bool {
	return p.canaryDomain != "" && normalizeHost(host) == p.canaryDomain
}

// NewProxy creates a Proxy with the given filter.
// When active is true, the policy is enforced immediately.
// When active is false, all traffic is allowed until EnablePolicy is called.
func NewProxy(filter *Filter, active bool) *Proxy {
	p := &Proxy{log: newDomainLog()}
	p.configuredFilter.Store(filter)
	if active {
		p.activeFilter.Store(filter)
		p.policyActive.Store(true)
	}
	return p
}

// SetUpstreamProxy configures an optional parent HTTP proxy. When configured,
// allowed outbound traffic is forwarded through the parent proxy instead of
// dialing the destination directly.
func (p *Proxy) SetUpstreamProxy(rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		p.upstreamProxy = nil
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("parse upstream proxy %q: %w", rawURL, err)
	}
	if u.Scheme != "http" {
		return fmt.Errorf("upstream proxy %q: only http scheme is supported", rawURL)
	}
	if u.Host == "" {
		return fmt.Errorf("upstream proxy %q: missing host", rawURL)
	}
	p.upstreamProxy = u
	return nil
}

// EnablePolicy activates the configured filter.
func (p *Proxy) EnablePolicy() {
	p.activeFilter.Store(p.configuredFilter.Load())
	p.policyActive.Store(true)
	log.Printf("[nfa] policy enabled")
}

// SetPolicy replaces the configured filter. If the policy is already active,
// the new filter takes effect immediately.
func (p *Proxy) SetPolicy(filter *Filter) {
	p.configuredFilter.Store(filter)
	if p.policyActive.Load() {
		p.activeFilter.Store(filter)
	}
	log.Printf("[nfa] policy configured (count_mode=%t)", filter.IsCountMode())
}

func (p *Proxy) effectiveFilter() *Filter {
	if f := p.activeFilter.Load(); f != nil {
		return f
	}
	return passthroughFilter
}

// Run starts the proxy on the given listener and blocks until lis is closed.
func (p *Proxy) Run(lis net.Listener) error {
	log.Printf("[nfa] proxy listening on %s", lis.Addr())
	for {
		conn, err := lis.Accept()
		if err != nil {
			return err
		}
		go p.handle(conn)
	}
}

func (p *Proxy) handle(conn net.Conn) {
	defer conn.Close() //nolint:errcheck

	br := bufio.NewReaderSize(conn, 4096)

	first, err := br.Peek(1)
	if err != nil {
		return
	}

	if first[0] == 0x16 {
		p.handleTransparentTLS(conn, br)
		return
	}

	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		p.handleCONNECT(conn, req)
	} else {
		p.handleHTTP(conn, br, req)
	}
}

func (p *Proxy) handleCONNECT(conn net.Conn, req *http.Request) {
	host, _, err := net.SplitHostPort(req.Host)
	if err != nil {
		host = req.Host
	}

	f := p.effectiveFilter()
	result := f.Check(host)
	p.log.record(host, result)
	if result == FilterResultBlocked && f.IsCountMode() {
		log.Printf("[nfa] CONNECT count-blocked (passed through): %s", req.Host)
	} else {
		log.Printf("[nfa] CONNECT %s: %s", result, req.Host)
	}

	if result == FilterResultBlocked && !f.IsCountMode() {
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 403 Forbidden\r\n\r\nblocked by network filter\n")
		return
	}

	upConn, err := p.dialTunnel(req.Host)
	if err != nil {
		log.Printf("[nfa] CONNECT dial error %s: %v", req.Host, err)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n%v\n", err)
		return
	}
	defer upConn.Close() //nolint:errcheck

	_, _ = fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	pipe(conn, upConn)
}

func (p *Proxy) handleHTTP(conn net.Conn, br *bufio.Reader, req *http.Request) {
	transport := p.httpTransport()
	defer transport.CloseIdleConnections()

	for {
		host := req.Host
		if host == "" {
			host = req.URL.Host
		}

		f := p.effectiveFilter()
		result := f.CheckHTTP(host, req.URL)
		p.log.record(host, result)
		if result == FilterResultBlocked && f.IsCountMode() {
			log.Printf("[nfa] HTTP count-blocked (passed through): %s", host)
		} else {
			log.Printf("[nfa] HTTP %s: %s", result, host)
		}

		if result == FilterResultBlocked && !f.IsCountMode() {
			resp := &http.Response{
				Status:     "403 Forbidden",
				StatusCode: http.StatusForbidden,
				Proto:      "HTTP/1.1",
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     http.Header{"Content-Type": []string{"text/plain"}, "Connection": []string{"close"}},
				Body:       io.NopCloser(strings.NewReader("blocked by network filter\n")),
			}
			_ = resp.Write(conn)
			return
		}

		// A configured canary never leaves the Pod, but its 403/204 result still
		// comes from the active policy's ordinary classification above.
		if p.isCanary(host) {
			resp := &http.Response{
				Status: "204 No Content", StatusCode: http.StatusNoContent,
				Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
				Header: http.Header{"Connection": []string{"close"}},
				Body:   io.NopCloser(strings.NewReader("")),
			}
			_ = resp.Write(conn)
			return
		}

		if req.URL.Scheme == "" {
			req.URL.Scheme = "http"
		}
		// Route to the same authority that was checked by the policy. A proxy-form
		// request normally repeats it in URL.Host, but do not trust a mismatched
		// absolute URI to select a different upstream.
		req.URL.Host = host
		req.RequestURI = ""
		req.Header.Del("Proxy-Connection")

		resp, err := transport.RoundTrip(req)
		if err != nil {
			log.Printf("[nfa] HTTP round trip error %s: %v", host, err)
			badGateway := &http.Response{
				Status:     "502 Bad Gateway",
				StatusCode: http.StatusBadGateway,
				Proto:      "HTTP/1.1",
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     http.Header{"Connection": []string{"close"}},
				Body:       io.NopCloser(strings.NewReader(fmt.Sprintf("round trip error: %v\n", err))),
			}
			_ = badGateway.Write(conn)
			return
		}

		writeErr := resp.Write(conn)
		_ = resp.Body.Close()
		if writeErr != nil || req.Close || resp.Close {
			return
		}

		next, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req = next
	}
}

func (p *Proxy) httpTransport() *http.Transport {
	return &http.Transport{
		Proxy:               http.ProxyURL(p.upstreamProxy),
		DialContext:         (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSHandshakeTimeout: dialTimeout,
	}
}

func (p *Proxy) handleTransparentTLS(conn net.Conn, br *bufio.Reader) {
	sni, raw, err := PeekSNI(br)
	if err != nil {
		log.Printf("[nfa] TLS: SNI parse error (fail-open): %v", err)
		return
	}

	f := p.effectiveFilter()
	result := f.Check(sni)
	p.log.record(sni, result)
	if result == FilterResultBlocked && f.IsCountMode() {
		log.Printf("[nfa] TLS count-blocked (passed through): %s", sni)
	} else {
		log.Printf("[nfa] TLS %s: %s", result, sni)
	}

	if result == FilterResultBlocked && !f.IsCountMode() {
		return
	}

	upstream := net.JoinHostPort(sni, "443")
	upConn, err := p.dialTunnel(upstream)
	if err != nil {
		log.Printf("[nfa] TLS dial error %s: %v", upstream, err)
		return
	}
	defer upConn.Close() //nolint:errcheck

	if _, err := upConn.Write(raw); err != nil {
		return
	}
	pipe(io.MultiReader(br, conn), upConn, conn)
}

func (p *Proxy) dialTunnel(target string) (net.Conn, error) {
	if p.upstreamProxy == nil {
		return net.DialTimeout("tcp", target, dialTimeout)
	}

	upConn, err := net.DialTimeout("tcp", p.upstreamProxyAddress(), dialTimeout)
	if err != nil {
		return nil, err
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	p.setProxyAuthorization(req)
	if err := req.Write(upConn); err != nil {
		_ = upConn.Close()
		return nil, err
	}

	br := bufio.NewReader(upConn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = upConn.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		_ = upConn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT %s returned %s", target, resp.Status)
	}
	return &bufferedConn{Conn: upConn, reader: br}, nil
}

func (p *Proxy) setProxyAuthorization(req *http.Request) {
	if p.upstreamProxy == nil {
		return
	}
	if p.upstreamProxy.User == nil {
		req.Header.Del("Proxy-Authorization")
		return
	}
	password, _ := p.upstreamProxy.User.Password()
	credential := p.upstreamProxy.User.Username() + ":" + password
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential)))
}

func (p *Proxy) upstreamProxyAddress() string {
	port := p.upstreamProxy.Port()
	if port == "" {
		port = "80"
	}
	return net.JoinHostPort(p.upstreamProxy.Hostname(), port)
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func pipe(a, b interface{ Read([]byte) (int, error) }, extras ...io.Writer) {
	aConn, aOK := a.(net.Conn)
	bConn, bOK := b.(net.Conn)
	if !aOK || !bOK {
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(b.(io.Writer), a.(io.Reader)); done <- struct{}{} }()
		go func() {
			if len(extras) > 0 {
				_, _ = io.Copy(io.MultiWriter(extras...), b.(io.Reader))
			} else {
				_, _ = io.Copy(a.(io.Writer), b.(io.Reader))
			}
			done <- struct{}{}
		}()
		<-done
		return
	}

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(bConn, aConn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(aConn, bConn); done <- struct{}{} }()
	<-done
}
