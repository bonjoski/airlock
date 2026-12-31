// Package proxy provides an in-process, lightweight HTTP/HTTPS forward proxy
// that filters outbound requests against verified package registry domains (V-02/V-08).
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/interactive"
)

// DefaultAllowedRegistries defines verified package manager registry endpoints.
var DefaultAllowedRegistries = []string{
	"registry.npmjs.org",
	"registry.yarnpkg.com",
	"pypi.org",
	"files.pythonhosted.org",
	"crates.io",
	"static.crates.io",
	"index.crates.io",
	"rubygems.org",
}

// PromptHandler callback for interactive runtime permission prompts.
type PromptHandler func(domain string) interactive.Grant

// Proxy defines the interface for an ephemeral egress forward proxy with DNS support.
type Proxy interface {
	Port() int
	DNSPort() int
	URL() string
	Close() error
}

const (
	// DefaultMaxProxyConns caps concurrent TCP proxy connections.
	DefaultMaxProxyConns = 64
	// DefaultMaxDNSConcurrency caps concurrent UDP DNS worker goroutines.
	DefaultMaxDNSConcurrency = 128
	// DefaultProxyReadTimeout bounds per-request HTTP header/frame reads.
	DefaultProxyReadTimeout = 15 * time.Second
	// DefaultProxyWriteTimeout bounds per-response HTTP writes.
	DefaultProxyWriteTimeout = 30 * time.Second
	// DefaultTunnelIdleTimeout bounds idle periods on tunneled HTTPS CONNECT streams.
	DefaultTunnelIdleTimeout = 60 * time.Second
)

// Options specifies configuration options for the egress forward proxy.
type Options struct {
	AllowedDomains          []string
	AllowedConnectPorts     []int
	AllowPrivateIPsForTests bool
	Logger                  audit.Logger
	PromptHandler           PromptHandler
	ConfigPath              string
	CanaryMatcher           CanaryMatcher
	MaxConns                int
	MaxDNSConcurrency       int
	ReadTimeout             time.Duration
	WriteTimeout            time.Duration
	TunnelIdleTimeout       time.Duration
}

// EgressProxy implements an ephemeral localhost forward proxy with domain whitelisting and DNS interception.
type EgressProxy struct {
	listener            net.Listener
	port                int
	dnsServer           *DNSServer
	allowedDomains      map[string]bool
	domainRules         []string
	allowedConnectPorts map[int]bool
	allowPrivateForTest bool
	dialer              *net.Dialer
	httpTransport       *http.Transport
	domainMu            sync.RWMutex
	promptHandler       PromptHandler
	configPath          string
	logger              audit.Logger
	canaryMatcher       CanaryMatcher
	connSem             *semaphore.Weighted
	readTimeout         time.Duration
	writeTimeout        time.Duration
	tunnelIdleTimeout   time.Duration
	rejectedConns       atomic.Int64
	ctx                 context.Context
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	mu                  sync.Mutex
	closed              bool
}

// New creates and starts an ephemeral forward proxy on an unprivileged localhost port.
func New(extraAllowedDomains []string) (*EgressProxy, error) {
	return NewWithLogger(extraAllowedDomains, &audit.NopLogger{})
}

// NewWithLogger creates an ephemeral forward proxy with structured audit telemetry.
func NewWithLogger(extraAllowedDomains []string, logger audit.Logger) (*EgressProxy, error) {
	return NewWithOptions(Options{
		AllowedDomains: extraAllowedDomains,
		Logger:         logger,
	})
}

// NewWithOptions creates an ephemeral forward proxy with full options (prompter, configPath, logger).
func NewWithOptions(opts Options) (*EgressProxy, error) {
	if opts.Logger == nil {
		opts.Logger = &audit.NopLogger{}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("proxy: failed to bind localhost listener: %w", err)
	}

	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		return nil, fmt.Errorf("proxy: unexpected non-TCP listener address: %T", listener.Addr())
	}

	allowed := make(map[string]bool, len(DefaultAllowedRegistries)+len(opts.AllowedDomains))
	var rules []string

	for _, domain := range DefaultAllowedRegistries {
		lower := strings.ToLower(domain)
		allowed[lower] = true
		rules = append(rules, lower)
	}
	for _, domain := range opts.AllowedDomains {
		if trimmed := strings.ToLower(strings.TrimSpace(domain)); trimmed != "" {
			allowed[trimmed] = true
			rules = append(rules, trimmed)
		}
	}

	maxConns := opts.MaxConns
	if maxConns <= 0 {
		maxConns = DefaultMaxProxyConns
	}
	maxDNS := opts.MaxDNSConcurrency
	if maxDNS <= 0 {
		maxDNS = DefaultMaxDNSConcurrency
	}
	readTimeout := opts.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultProxyReadTimeout
	}
	writeTimeout := opts.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultProxyWriteTimeout
	}
	tunnelIdleTimeout := opts.TunnelIdleTimeout
	if tunnelIdleTimeout <= 0 {
		tunnelIdleTimeout = DefaultTunnelIdleTimeout
	}

	dnsServer, err := NewDNSServerWithOptions(DNSOptions{
		AllowedDomains:          allowed,
		DomainRules:             rules,
		AllowPrivateIPsForTests: opts.AllowPrivateIPsForTests,
		Logger:                  opts.Logger,
		PromptHandler:           opts.PromptHandler,
		ConfigPath:              opts.ConfigPath,
		CanaryMatcher:           opts.CanaryMatcher,
		MaxConcurrency:          maxDNS,
	})
	if err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("proxy: failed to start dns forwarder: %w", err)
	}

	connectPorts := make(map[int]bool)
	if len(opts.AllowedConnectPorts) == 0 {
		connectPorts[443] = true
	} else {
		for _, cp := range opts.AllowedConnectPorts {
			if cp > 0 && cp <= 65535 {
				connectPorts[cp] = true
			}
		}
	}

	safeDialer := newSafeDialer(10*time.Second, opts.AllowPrivateIPsForTests)
	transport := &http.Transport{
		DialContext:           safeDialer.DialContext,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          32,
		DisableCompression:    true,
	}

	ctx, cancel := context.WithCancel(context.Background())

	p := &EgressProxy{
		listener:            listener,
		port:                tcpAddr.Port,
		dnsServer:           dnsServer,
		allowedDomains:      allowed,
		domainRules:         rules,
		allowedConnectPorts: connectPorts,
		allowPrivateForTest: opts.AllowPrivateIPsForTests,
		dialer:              safeDialer,
		httpTransport:       transport,
		promptHandler:       opts.PromptHandler,
		configPath:          opts.ConfigPath,
		logger:              opts.Logger,
		canaryMatcher:       opts.CanaryMatcher,
		connSem:             semaphore.NewWeighted(int64(maxConns)),
		readTimeout:         readTimeout,
		writeTimeout:        writeTimeout,
		tunnelIdleTimeout:   tunnelIdleTimeout,
		ctx:                 ctx,
		cancel:              cancel,
	}

	p.wg.Add(1)
	go p.serve()

	return p, nil
}

// Port returns the assigned localhost HTTP proxy port.
func (p *EgressProxy) Port() int {
	return p.port
}

// DNSPort returns the assigned localhost DNS interceptor port.
func (p *EgressProxy) DNSPort() int {
	if p.dnsServer != nil {
		return p.dnsServer.Port()
	}
	return 0
}

// URL returns the proxy address formatted for HTTP_PROXY / HTTPS_PROXY.
func (p *EgressProxy) URL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", p.port)
}

// RejectedConns returns the total number of TCP proxy connections shed at the concurrency cap.
func (p *EgressProxy) RejectedConns() int64 {
	return p.rejectedConns.Load()
}

// RejectedDNSQueries returns the total number of UDP DNS queries shed at the concurrency cap.
func (p *EgressProxy) RejectedDNSQueries() int64 {
	if p.dnsServer == nil {
		return 0
	}
	return p.dnsServer.RejectedQueries()
}

// Close gracefully terminates the proxy listener, DNS forwarder, and waits for active connections.
func (p *EgressProxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.cancel()
	err := p.listener.Close()
	p.mu.Unlock()

	if p.dnsServer != nil {
		_ = p.dnsServer.Close()
	}
	if p.httpTransport != nil {
		p.httpTransport.CloseIdleConnections()
	}

	p.wg.Wait()
	return err
}

func (p *EgressProxy) serve() {
	defer p.wg.Done()

	for {
		conn, err := p.listener.Accept()
		if err != nil {
			select {
			case <-p.ctx.Done():
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					time.Sleep(5 * time.Millisecond)
					continue
				}
				return
			}
		}

		if !p.connSem.TryAcquire(1) {
			p.rejectedConns.Add(1)
			_ = conn.Close()
			continue
		}

		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer p.connSem.Release(1)
			p.handleConnection(c)
		}(conn)
	}
}

const (
	maxProxyHeaderBytes   = 64 * 1024
	maxProxyBodyBytes     = 64 * 1024 * 1024
	maxCanaryBodyScanSize = 1 << 20 // 1 MiB bounded scan for plaintext HTTP canary tripwire
)

func (p *EgressProxy) handleConnection(client net.Conn) {
	defer client.Close()
	stopClose := context.AfterFunc(p.ctx, func() {
		_ = client.Close()
	})
	defer stopClose()

	_ = client.SetReadDeadline(time.Now().Add(p.readTimeout))
	_ = client.SetWriteDeadline(time.Now().Add(p.writeTimeout))
	hdrGuard := newBoundedHeaderReader(client, maxProxyHeaderBytes)
	reader := bufio.NewReader(hdrGuard)
	clientAddr := client.RemoteAddr().String()

	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	hdrGuard.disable()

	if req.Method == http.MethodConnect {
		p.handleConnect(client, reader, req, clientAddr)
		return
	}

	// Plain HTTP forwarding: parse and validate EVERY request on the connection (AIR-04)
	p.handlePlainHTTP(client, reader, hdrGuard, req, clientAddr)
}

func (p *EgressProxy) writeRaw(client net.Conn, payload string) bool {
	_ = client.SetWriteDeadline(time.Now().Add(p.writeTimeout))
	_, err := client.Write([]byte(payload))
	return err == nil
}

func (p *EgressProxy) handleConnect(client net.Conn, reader *bufio.Reader, req *http.Request, clientAddr string) {
	rawTarget := req.Host
	if rawTarget == "" && req.URL != nil {
		rawTarget = req.URL.Host
	}

	host, port, err := splitHostPortDefault(rawTarget, 443)
	if err != nil || host == "" {
		p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}

	// Enforce allowed CONNECT ports (443 by default) (AIR-04)
	if !p.allowedConnectPorts[port] {
		_ = p.logger.LogNetwork(audit.NetworkRecord{
			Protocol:   "https_connect",
			Host:       host,
			Port:       port,
			Action:     "DENY",
			Reason:     "connect_port_not_allowed",
			ClientAddr: clientAddr,
		})
		p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Airlock Sandbox: CONNECT port not permitted.\r\n")
		return
	}

	// Plaintext CONNECT target/header Canary Tripwire Scan (RFC-2026-11-27-69):
	if p.canaryMatcher != nil {
		if matched, detail := p.scanHTTPRequestForCanary(req); matched {
			_ = p.logger.LogNetwork(audit.NetworkRecord{
				Protocol:   "https_connect",
				Host:       "<redacted-canary-host>",
				Port:       port,
				Action:     "DENY",
				Reason:     "canary_exfiltration_detected",
				ClientAddr: clientAddr,
			})
			_ = p.logger.LogSecurity(audit.SecurityRecord{
				Category: "CANARY_TRIPWIRE_TRIGGERED",
				Details:  formatCanaryAuditDetails("https_connect", detail),
			})
			p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock Sandbox: Canary tripwire triggered.\r\n")
			return
		}
	}

	// Reject literal private/loopback/IMDS IP targets immediately (AIR-04)
	if ip := net.ParseIP(host); ip != nil && !p.allowPrivateForTest {
		if blocked, reason := IsBlockedEgressIP(ip); blocked {
			_ = p.logger.LogNetwork(audit.NetworkRecord{
				Protocol:   "https_connect",
				Host:       host,
				Port:       port,
				Action:     "DENY",
				Reason:     "blocked_ip_" + reason,
				ClientAddr: clientAddr,
			})
			p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Airlock Sandbox: Restricted target IP.\r\n")
			return
		}
	}

	// Verify target host against allowed domain whitelist & wildcard rules
	if !p.isDomainAllowed(host) {
		_ = p.logger.LogNetwork(audit.NetworkRecord{
			Protocol:   "https_connect",
			Host:       host,
			Port:       port,
			Action:     "DENY",
			Reason:     "domain_not_whitelisted",
			ClientAddr: clientAddr,
		})
		p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Airlock Sandbox: Target domain not whitelisted.\r\n")
		return
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	dialCtx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	remote, err := p.dialer.DialContext(dialCtx, "tcp", targetAddr)
	cancel()
	if err != nil {
		if errors.Is(err, errBlockedEgressIP) {
			_ = p.logger.LogNetwork(audit.NetworkRecord{
				Protocol:   "https_connect",
				Host:       host,
				Port:       port,
				Action:     "DENY",
				Reason:     "dns_rebinding_or_restricted_ip",
				ClientAddr: clientAddr,
			})
			p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Airlock Sandbox: Target resolved to restricted IP.\r\n")
			return
		}
		p.writeRaw(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer remote.Close()
	stopRemoteClose := context.AfterFunc(p.ctx, func() {
		_ = remote.Close()
	})
	defer stopRemoteClose()

	// 200 Connection Established
	if !p.writeRaw(client, "HTTP/1.1 200 Connection Established\r\n\r\n") {
		return
	}

	// Peek TLS ClientHello SNI and verify it matches the authorized CONNECT host (AIR-04)
	sni, helloBytes, err := peekTLSClientHelloSNI(client, reader, p.readTimeout)
	if err != nil {
		_ = p.logger.LogNetwork(audit.NetworkRecord{
			Protocol:   "https_connect",
			Host:       host,
			Port:       port,
			Action:     "DENY",
			Reason:     "invalid_tls_clienthello",
			ClientAddr: clientAddr,
		})
		return
	}

	isLiteralIP := net.ParseIP(host) != nil
	if (!isLiteralIP && !strings.EqualFold(sni, host)) || (isLiteralIP && sni != "" && !strings.EqualFold(sni, host)) {
		_ = p.logger.LogNetwork(audit.NetworkRecord{
			Protocol:   "https_connect",
			Host:       host,
			Port:       port,
			Action:     "DENY",
			Reason:     "tls_sni_mismatch",
			ClientAddr: clientAddr,
		})
		return
	}

	_ = p.logger.LogNetwork(audit.NetworkRecord{
		Protocol:   "https_connect",
		Host:       host,
		Port:       port,
		Action:     "ALLOW",
		Reason:     "whitelisted_domain",
		ClientAddr: clientAddr,
	})

	// Maintain bounded idle deadlines on the tunnel (never clear deadlines indefinitely).
	_ = client.SetReadDeadline(time.Now().Add(p.tunnelIdleTimeout))
	_ = remote.SetWriteDeadline(time.Now().Add(p.writeTimeout))
	if len(helloBytes) > 0 {
		if _, err := remote.Write(helloBytes); err != nil {
			return
		}
	}

	p.pipe(client, remote, reader)
}

func (p *EgressProxy) handlePlainHTTP(client net.Conn, reader *bufio.Reader, hdrGuard *boundedHeaderReader, firstReq *http.Request, clientAddr string) {
	req := firstReq
	for {
		if req.Body != nil {
			req.Body = http.MaxBytesReader(nil, req.Body, maxProxyBodyBytes)
		}

		if !p.forwardSingleHTTPRequest(client, req, clientAddr) {
			return
		}
		if req.Close {
			return
		}

		// Parse the next Keep-Alive HTTP request independently so Host smuggling is impossible (AIR-04)
		_ = client.SetReadDeadline(time.Now().Add(p.readTimeout))
		_ = client.SetWriteDeadline(time.Now().Add(p.writeTimeout))
		hdrGuard.reset()
		nextReq, err := http.ReadRequest(reader)
		hdrGuard.disable()
		if err != nil {
			return
		}
		req = nextReq
	}
}

func (p *EgressProxy) forwardSingleHTTPRequest(client net.Conn, req *http.Request, clientAddr string) bool {
	if req.URL == nil {
		p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return false
	}
	if req.URL.Scheme != "" && !strings.EqualFold(req.URL.Scheme, "http") {
		p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return false
	}

	rawURLHost := strings.TrimSpace(req.URL.Host)
	rawHdrHost := strings.TrimSpace(req.Host)
	if rawURLHost == "" && rawHdrHost == "" {
		p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return false
	}

	var host string
	var port int
	if rawURLHost != "" {
		h, pt, err := splitHostPortDefault(rawURLHost, 80)
		if err != nil {
			p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return false
		}
		host, port = h, pt
	}
	if rawHdrHost != "" {
		hdrH, hdrPt, err := splitHostPortDefault(rawHdrHost, 80)
		if err != nil {
			p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return false
		}
		// Reject mismatched absolute-URI host vs Host header smuggling (AIR-04)
		if host != "" && (!strings.EqualFold(host, hdrH) || port != hdrPt) {
			p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return false
		}
		host, port = hdrH, hdrPt
	}

	// Plaintext HTTP Canary Tripwire Scan (RFC-2026-11-27-69):
	// Scan URL, Host, headers, and bounded request body (up to 1 MiB) before allowlist or forwarding.
	if p.canaryMatcher != nil {
		if matched, detail := p.scanHTTPRequestForCanary(req); matched {
			_ = p.logger.LogNetwork(audit.NetworkRecord{
				Protocol:   "http_plain",
				Host:       "<redacted-canary-host>",
				Port:       port,
				Action:     "DENY",
				Reason:     "canary_exfiltration_detected",
				ClientAddr: clientAddr,
			})
			_ = p.logger.LogSecurity(audit.SecurityRecord{
				Category: "CANARY_TRIPWIRE_TRIGGERED",
				Details:  formatCanaryAuditDetails("http_plain", detail),
			})
			p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock Sandbox: Canary tripwire triggered.\r\n")
			return false
		}
	}

	if ip := net.ParseIP(host); ip != nil && !p.allowPrivateForTest {
		if blocked, reason := IsBlockedEgressIP(ip); blocked {
			_ = p.logger.LogNetwork(audit.NetworkRecord{
				Protocol:   "http_plain",
				Host:       host,
				Port:       port,
				Action:     "DENY",
				Reason:     "blocked_ip_" + reason,
				ClientAddr: clientAddr,
			})
			p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock Sandbox: Restricted target IP.\r\n")
			return false
		}
	}

	if !p.isDomainAllowed(host) {
		_ = p.logger.LogNetwork(audit.NetworkRecord{
			Protocol:   "http_plain",
			Host:       host,
			Port:       port,
			Action:     "DENY",
			Reason:     "domain_not_whitelisted",
			ClientAddr: clientAddr,
		})
		p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock Sandbox: Target domain not whitelisted.\r\n")
		return false
	}

	targetHostPort := net.JoinHostPort(host, strconv.Itoa(port))
	reqCtx, reqCancel := context.WithCancel(p.ctx)
	outReq := req.Clone(reqCtx)
	outReq.RequestURI = ""
	outReq.URL.Scheme = "http"
	outReq.URL.Host = targetHostPort
	outReq.Host = targetHostPort
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")

	resp, err := p.httpTransport.RoundTrip(outReq)
	if err != nil {
		reqCancel()
		if errors.Is(err, errBlockedEgressIP) {
			_ = p.logger.LogNetwork(audit.NetworkRecord{
				Protocol:   "http_plain",
				Host:       host,
				Port:       port,
				Action:     "DENY",
				Reason:     "dns_rebinding_or_restricted_ip",
				ClientAddr: clientAddr,
			})
			p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock Sandbox: Target resolved to restricted IP.\r\n")
			return false
		}
		p.writeRaw(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return false
	}
	guardedBody := newIdleTimeoutReadCloser(resp.Body, p.readTimeout, reqCancel)
	resp.Body = guardedBody
	defer func() {
		_ = guardedBody.Close()
		reqCancel()
	}()

	_ = p.logger.LogNetwork(audit.NetworkRecord{
		Protocol:   "http_plain",
		Host:       host,
		Port:       port,
		Action:     "ALLOW",
		Reason:     "whitelisted_domain",
		ClientAddr: clientAddr,
	})

	_ = client.SetWriteDeadline(time.Now().Add(p.writeTimeout))
	if err := resp.Write(client); err != nil {
		return false
	}
	return !resp.Close
}

// idleTimeoutReadCloser cancels the upstream request context if no body bytes
// arrive within timeout, preventing stalled upstream responses from pinning
// proxy semaphore slots indefinitely.
type idleTimeoutReadCloser struct {
	rc      io.ReadCloser
	timeout time.Duration
	mu      sync.Mutex
	timer   *time.Timer
	closed  bool
}

func newIdleTimeoutReadCloser(rc io.ReadCloser, timeout time.Duration, cancel context.CancelFunc) *idleTimeoutReadCloser {
	r := &idleTimeoutReadCloser{
		rc:      rc,
		timeout: timeout,
	}
	if timeout > 0 && cancel != nil {
		r.timer = time.AfterFunc(timeout, cancel)
	}
	return r
}

func (r *idleTimeoutReadCloser) Read(p []byte) (int, error) {
	r.mu.Lock()
	if r.timer != nil && !r.closed {
		r.timer.Reset(r.timeout)
	}
	r.mu.Unlock()
	n, err := r.rc.Read(p)
	if n > 0 {
		r.mu.Lock()
		if r.timer != nil && !r.closed {
			r.timer.Reset(r.timeout)
		}
		r.mu.Unlock()
	}
	return n, err
}

func (r *idleTimeoutReadCloser) Close() error {
	r.mu.Lock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()
	return r.rc.Close()
}

func copyWithIdleDeadline(dst net.Conn, src io.Reader, srcConn net.Conn, idleTimeout time.Duration, lastActivity *atomic.Int64) {
	buf := make([]byte, 32*1024)
	deadlineDur := idleTimeout
	for {
		_ = srcConn.SetReadDeadline(time.Now().Add(deadlineDur))
		n, err := src.Read(buf)
		if n > 0 {
			lastActivity.Store(time.Now().UnixNano())
			_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return
			}
			lastActivity.Store(time.Now().UnixNano())
			deadlineDur = idleTimeout
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				remaining := idleTimeout - time.Since(time.Unix(0, lastActivity.Load()))
				if remaining > 0 {
					deadlineDur = remaining
					continue
				}
			}
			return
		}
	}
}

func (p *EgressProxy) pipe(client, remote net.Conn, reader *bufio.Reader) {
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	var pipeWg sync.WaitGroup
	pipeWg.Add(2)

	go func() {
		defer pipeWg.Done()
		copyWithIdleDeadline(remote, reader, client, p.tunnelIdleTimeout, &lastActivity)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	go func() {
		defer pipeWg.Done()
		copyWithIdleDeadline(client, remote, remote, p.tunnelIdleTimeout, &lastActivity)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	pipeWg.Wait()
}

func (p *EgressProxy) isDomainAllowed(host string) bool {
	hostLower := strings.ToLower(strings.TrimSuffix(host, "."))

	p.domainMu.RLock()
	if p.allowedDomains[hostLower] {
		p.domainMu.RUnlock()
		return true
	}

	for _, rule := range p.domainRules {
		if config.MatchDomain(rule, hostLower) {
			p.domainMu.RUnlock()
			return true
		}
	}
	p.domainMu.RUnlock()

	// Dynamic capability grant prompt
	if p.promptHandler != nil {
		grant := p.promptHandler(hostLower)
		switch grant {
		case interactive.GrantOnce:
			return true
		case interactive.GrantSession:
			p.domainMu.Lock()
			p.allowedDomains[hostLower] = true
			p.domainRules = append(p.domainRules, hostLower)
			if p.dnsServer != nil {
				p.dnsServer.AddAllowedDomain(hostLower)
			}
			p.domainMu.Unlock()
			return true
		case interactive.GrantPersist:
			p.domainMu.Lock()
			p.allowedDomains[hostLower] = true
			p.domainRules = append(p.domainRules, hostLower)
			if p.dnsServer != nil {
				p.dnsServer.AddAllowedDomain(hostLower)
			}
			p.domainMu.Unlock()
			if p.configPath != "" {
				_ = config.AppendAllowedDomain(p.configPath, hostLower)
			}
			return true
		}
	}

	return false
}

func matchCanaryWithDetail(matcher CanaryMatcher, payload []byte) (bool, CanaryMatchDetail) {
	if matcher == nil || len(payload) == 0 {
		return false, CanaryMatchDetail{}
	}
	if detailed, ok := matcher.(*SessionCanaryMatcher); ok {
		detail, matched := detailed.MatchDetail(payload)
		return matched, detail
	}
	if matched, canaryID, kind := matcher.Match(payload); matched {
		return true, CanaryMatchDetail{
			CanaryID: canaryID,
			Kind:     kind,
		}
	}
	return false, CanaryMatchDetail{}
}

func formatCanaryAuditDetails(vector string, d CanaryMatchDetail) string {
	return fmt.Sprintf("vector=%s canary_id=%s kind=%s session_id=%s value_sha512=%s encoding=%s",
		vector, d.CanaryID, d.Kind, d.SessionID, d.ValueSHA512, d.Encoding)
}

func (p *EgressProxy) scanHTTPRequestForCanary(req *http.Request) (bool, CanaryMatchDetail) {
	if req.URL != nil {
		if ok, d := matchCanaryWithDetail(p.canaryMatcher, []byte(req.URL.String())); ok {
			return true, d
		}
	}
	if req.Host != "" {
		if ok, d := matchCanaryWithDetail(p.canaryMatcher, []byte(req.Host)); ok {
			return true, d
		}
	}
	for k, vals := range req.Header {
		if ok, d := matchCanaryWithDetail(p.canaryMatcher, []byte(k)); ok {
			return true, d
		}
		for _, v := range vals {
			if ok, d := matchCanaryWithDetail(p.canaryMatcher, []byte(v)); ok {
				return true, d
			}
		}
	}
	if req.Body != nil {
		origBody := req.Body
		sample, err := io.ReadAll(io.LimitReader(origBody, maxCanaryBodyScanSize))
		req.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(sample), origBody),
			Closer: origBody,
		}
		if err == nil && len(sample) > 0 {
			if ok, d := matchCanaryWithDetail(p.canaryMatcher, sample); ok {
				return true, d
			}
		}
	}
	return false, CanaryMatchDetail{}
}
