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

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/interactive"
)

func (p *EgressProxy) handleConnection(client net.Conn) {
	defer func() { _ = client.Close() }()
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
	host, port, ok := p.authorizeConnectTarget(client, req, clientAddr)
	if !ok {
		return
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	dialCtx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	remote, err := p.dialer.DialContext(dialCtx, "tcp", targetAddr)
	cancel()
	if err != nil {
		if errors.Is(err, errBlockedEgressIP) {
			p.denyAndLogNetwork(client, "https_connect", host, port, "dns_rebinding_or_restricted_ip", clientAddr,
				"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Airlock Sandbox: Target resolved to restricted IP.\r\n")
			return
		}
		p.writeRaw(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer func() { _ = remote.Close() }()
	stopRemoteClose := context.AfterFunc(p.ctx, func() { _ = remote.Close() })
	defer stopRemoteClose()

	if !p.writeRaw(client, "HTTP/1.1 200 Connection Established\r\n\r\n") {
		return
	}

	helloBytes, ok := p.verifyConnectTLSAndLog(client, reader, host, port, clientAddr)
	if !ok {
		return
	}

	_ = client.SetReadDeadline(time.Now().Add(p.tunnelIdleTimeout))
	_ = remote.SetWriteDeadline(time.Now().Add(p.writeTimeout))
	if len(helloBytes) > 0 {
		if _, err := remote.Write(helloBytes); err != nil {
			return
		}
	}
	p.pipe(client, remote, reader)
}

func (p *EgressProxy) authorizeConnectTarget(client net.Conn, req *http.Request, clientAddr string) (string, int, bool) {
	rawTarget := req.Host
	if rawTarget == "" && req.URL != nil {
		rawTarget = req.URL.Host
	}
	host, port, err := splitHostPortDefault(rawTarget, 443)
	if err != nil || host == "" {
		p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return "", 0, false
	}
	if !p.allowedConnectPorts[port] {
		p.denyAndLogNetwork(client, "https_connect", host, port, "connect_port_not_allowed", clientAddr,
			"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Airlock Sandbox: CONNECT port not permitted.\r\n")
		return "", 0, false
	}
	if p.checkRequestCanary(client, req, "https_connect", port, clientAddr, false) {
		return "", 0, false
	}
	if ip := net.ParseIP(host); ip != nil && !p.allowPrivateForTest {
		if blocked, reason := IsBlockedEgressIP(ip); blocked {
			p.denyAndLogNetwork(client, "https_connect", host, port, "blocked_ip_"+reason, clientAddr,
				"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Airlock Sandbox: Restricted target IP.\r\n")
			return "", 0, false
		}
	}
	if !p.isDomainAllowed(host) {
		p.denyAndLogNetwork(client, "https_connect", host, port, "domain_not_whitelisted", clientAddr,
			"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Airlock Sandbox: Target domain not whitelisted.\r\n")
		return "", 0, false
	}
	return host, port, true
}

func (p *EgressProxy) verifyConnectTLSAndLog(client net.Conn, reader *bufio.Reader, host string, port int, clientAddr string) ([]byte, bool) {
	sni, helloBytes, err := peekTLSClientHelloSNI(client, reader, p.readTimeout)
	if err != nil {
		_ = p.logger.LogNetwork(audit.NetworkRecord{Protocol: "https_connect", Host: host, Port: port, Action: "DENY", Reason: "invalid_tls_clienthello", ClientAddr: clientAddr})
		return nil, false
	}
	isLiteralIP := net.ParseIP(host) != nil
	if (!isLiteralIP && !strings.EqualFold(sni, host)) || (isLiteralIP && sni != "" && !strings.EqualFold(sni, host)) {
		_ = p.logger.LogNetwork(audit.NetworkRecord{Protocol: "https_connect", Host: host, Port: port, Action: "DENY", Reason: "tls_sni_mismatch", ClientAddr: clientAddr})
		return nil, false
	}
	_ = p.logger.LogNetwork(audit.NetworkRecord{Protocol: "https_connect", Host: host, Port: port, Action: "ALLOW", Reason: "whitelisted_domain", ClientAddr: clientAddr})
	return helloBytes, true
}

func (p *EgressProxy) denyAndLogNetwork(client net.Conn, proto, host string, port int, reason, clientAddr, rawResp string) {
	_ = p.logger.LogNetwork(audit.NetworkRecord{
		Protocol:   proto,
		Host:       host,
		Port:       port,
		Action:     "DENY",
		Reason:     reason,
		ClientAddr: clientAddr,
	})
	p.writeRaw(client, rawResp)
}

func (p *EgressProxy) checkRequestCanary(client net.Conn, req *http.Request, proto string, port int, clientAddr string, closeConn bool) bool {
	if p.canaryMatcher == nil {
		return false
	}
	matched, detail := p.scanHTTPRequestForCanary(req)
	if !matched {
		return false
	}
	_ = p.logger.LogNetwork(audit.NetworkRecord{
		Protocol:   proto,
		Host:       "<redacted-canary-host>",
		Port:       port,
		Action:     "DENY",
		Reason:     "canary_exfiltration_detected",
		ClientAddr: clientAddr,
	})
	_ = p.logger.LogSecurity(audit.SecurityRecord{
		Category: "CANARY_TRIPWIRE_TRIGGERED",
		Details:  formatCanaryAuditDetails(proto, detail),
	})
	if closeConn {
		p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock Sandbox: Canary tripwire triggered.\r\n")
	} else {
		p.writeRaw(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Airlock Sandbox: Canary tripwire triggered.\r\n")
	}
	return true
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
	host, port, ok := p.authorizeHTTPTarget(client, req, clientAddr)
	if !ok {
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

	resp, err := p.httpTransport.RoundTrip(outReq) //nolint:bodyclose // resp.Body is wrapped in guardedBody and closed in defer below
	if err != nil {
		reqCancel()
		if errors.Is(err, errBlockedEgressIP) {
			p.denyAndLogNetwork(client, "http_plain", host, port, "dns_rebinding_or_restricted_ip", clientAddr,
				"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock Sandbox: Target resolved to restricted IP.\r\n")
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
		Protocol: "http_plain", Host: host, Port: port, Action: "ALLOW", Reason: "whitelisted_domain", ClientAddr: clientAddr,
	})
	_ = client.SetWriteDeadline(time.Now().Add(p.writeTimeout))
	if err := resp.Write(client); err != nil {
		return false
	}
	return !resp.Close
}

func (p *EgressProxy) authorizeHTTPTarget(client net.Conn, req *http.Request, clientAddr string) (string, int, bool) {
	if req.URL == nil || (req.URL.Scheme != "" && !strings.EqualFold(req.URL.Scheme, "http")) {
		p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return "", 0, false
	}
	rawURLHost := strings.TrimSpace(req.URL.Host)
	rawHdrHost := strings.TrimSpace(req.Host)
	if rawURLHost == "" && rawHdrHost == "" {
		p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return "", 0, false
	}

	var host string
	var port int
	if rawURLHost != "" {
		h, pt, err := splitHostPortDefault(rawURLHost, 80)
		if err != nil {
			p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return "", 0, false
		}
		host, port = h, pt
	}
	if rawHdrHost != "" {
		hdrH, hdrPt, err := splitHostPortDefault(rawHdrHost, 80)
		if err != nil || (host != "" && (!strings.EqualFold(host, hdrH) || port != hdrPt)) {
			p.writeRaw(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return "", 0, false
		}
		host, port = hdrH, hdrPt
	}
	if p.checkRequestCanary(client, req, "http_plain", port, clientAddr, true) {
		return "", 0, false
	}
	if ip := net.ParseIP(host); ip != nil && !p.allowPrivateForTest {
		if blocked, reason := IsBlockedEgressIP(ip); blocked {
			p.denyAndLogNetwork(client, "http_plain", host, port, "blocked_ip_"+reason, clientAddr,
				"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock Sandbox: Restricted target IP.\r\n")
			return "", 0, false
		}
	}
	if !p.isDomainAllowed(host) {
		p.denyAndLogNetwork(client, "http_plain", host, port, "domain_not_whitelisted", clientAddr,
			"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock Sandbox: Target domain not whitelisted.\r\n")
		return "", 0, false
	}
	return host, port, true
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
