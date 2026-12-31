// Package proxy provides DNS interception, forwarding, and tunneling neutralization (V-08).
package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/interactive"
)

// DNSHeader represents the 12-byte header of an RFC 1035 DNS message.
type DNSHeader struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// DNSServer provides an in-process, localhost DNS forwarder that filters
// hostname resolution requests against the verified domain whitelist (V-08).
type DNSServer struct {
	conn                *net.UDPConn
	port                int
	allowedDomains      map[string]bool
	domainRules         []string
	allowPrivateForTest bool
	domainMu            sync.RWMutex
	logger              audit.Logger
	promptHandler       PromptHandler
	configPath          string
	canaryMatcher       CanaryMatcher
	querySem            *semaphore.Weighted
	readTimeout         time.Duration
	rejectedQueries     atomic.Int64
	ctx                 context.Context
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	mu                  sync.Mutex
	closed              bool
}

// NewDNSServer creates and starts an ephemeral DNS listener on 127.0.0.1:0.
func NewDNSServer(allowedDomains map[string]bool, logger audit.Logger) (*DNSServer, error) {
	return NewDNSServerWithOptions(DNSOptions{
		AllowedDomains: allowedDomains,
		Logger:         logger,
	})
}

// DNSOptions specifies configuration for the DNS interception server.
type DNSOptions struct {
	AllowedDomains          map[string]bool
	DomainRules             []string
	AllowPrivateIPsForTests bool
	Logger                  audit.Logger
	PromptHandler           PromptHandler
	ConfigPath              string
	CanaryMatcher           CanaryMatcher
	MaxConcurrency          int
	ReadTimeout             time.Duration
}

// NewDNSServerWithOptions creates a DNS forwarder with advanced options.
func NewDNSServerWithOptions(opts DNSOptions) (*DNSServer, error) {
	if opts.Logger == nil {
		opts.Logger = &audit.NopLogger{}
	}

	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("dns: failed to resolve udp addr: %w", err)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dns: failed to bind udp listener: %w", err)
	}

	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("dns: unexpected non-UDP local address: %T", conn.LocalAddr())
	}

	ctx, cancel := context.WithCancel(context.Background())

	rules := opts.DomainRules
	if len(rules) == 0 && opts.AllowedDomains != nil {
		for d := range opts.AllowedDomains {
			rules = append(rules, d)
		}
	}

	maxConcurrency := opts.MaxConcurrency
	if maxConcurrency <= 0 {
		maxConcurrency = DefaultMaxDNSConcurrency
	}
	readTimeout := opts.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = time.Second
	}

	s := &DNSServer{
		conn:                conn,
		port:                localAddr.Port,
		allowedDomains:      opts.AllowedDomains,
		domainRules:         rules,
		allowPrivateForTest: opts.AllowPrivateIPsForTests,
		logger:              opts.Logger,
		promptHandler:       opts.PromptHandler,
		configPath:          opts.ConfigPath,
		canaryMatcher:       opts.CanaryMatcher,
		querySem:            semaphore.NewWeighted(int64(maxConcurrency)),
		readTimeout:         readTimeout,
		ctx:                 ctx,
		cancel:              cancel,
	}

	s.wg.Add(1)
	go s.serve()

	return s, nil
}

// Port returns the ephemeral UDP port assigned to this DNS server.
func (s *DNSServer) Port() int {
	return s.port
}

// RejectedQueries returns the total number of UDP DNS queries shed at the concurrency cap.
func (s *DNSServer) RejectedQueries() int64 {
	return s.rejectedQueries.Load()
}

// AddAllowedDomain dynamically authorizes a domain at runtime.
func (s *DNSServer) AddAllowedDomain(domain string) {
	s.domainMu.Lock()
	defer s.domainMu.Unlock()
	d := strings.ToLower(strings.TrimSpace(domain))
	if s.allowedDomains == nil {
		s.allowedDomains = make(map[string]bool)
	}
	s.allowedDomains[d] = true
	s.domainRules = append(s.domainRules, d)
}

// Close gracefully terminates the DNS listener.
func (s *DNSServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	err := s.conn.Close()
	s.mu.Unlock()

	s.wg.Wait()
	return err
}

func (s *DNSServer) serve() {
	defer s.wg.Done()

	buf := make([]byte, 1024)
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(s.readTimeout))
		n, remoteAddr, err := s.conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.ctx.Done():
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}

		if n < 12 {
			continue // Malformed or truncated packet
		}

		if !s.querySem.TryAcquire(1) {
			s.rejectedQueries.Add(1)
			id := binary.BigEndian.Uint16(buf[0:2])
			// 12-byte SERVFAIL response is <= query size (zero amplification).
			s.sendError(id, 2, remoteAddr)
			continue
		}

		query := make([]byte, n)
		copy(query, buf[:n])

		s.wg.Add(1)
		go func(q []byte, rAddr net.Addr) {
			defer s.wg.Done()
			defer s.querySem.Release(1)
			s.handleQuery(q, rAddr)
		}(query, remoteAddr)
	}
}

func (s *DNSServer) handleQuery(query []byte, remoteAddr net.Addr) {
	header := DNSHeader{
		ID:      binary.BigEndian.Uint16(query[0:2]),
		Flags:   binary.BigEndian.Uint16(query[2:4]),
		QDCount: binary.BigEndian.Uint16(query[4:6]),
	}

	// Parse QNAME and QTYPE from question section
	domain, qtype, qnameLen, err := parseQuestion(query[12:])
	if err != nil {
		s.sendError(header.ID, 1, remoteAddr) // Format error
		return
	}

	qtypeStr := "A"
	if qtype == 28 {
		qtypeStr = "AAAA"
	}

	// Canary Tripwire Scan on DNS QNAME labels (RFC-2026-11-27-69):
	// Defeats <canary>.attacker.com DNS tunneling without ever logging the raw canary token.
	if s.canaryMatcher != nil {
		if matched, detail := matchCanaryWithDetail(s.canaryMatcher, []byte(domain)); matched {
			_ = s.logger.LogDNS(audit.DNSRecord{
				Domain:    "<redacted-canary-qname>",
				QueryType: qtypeStr,
				Action:    "DENY",
				Reason:    "canary_exfiltration_detected",
			})
			_ = s.logger.LogSecurity(audit.SecurityRecord{
				Category: "CANARY_TRIPWIRE_TRIGGERED",
				Details:  formatCanaryAuditDetails("dns_query", detail),
			})
			s.sendNXDomain(query, header.ID, qnameLen, remoteAddr)
			return
		}
	}

	// Policy Check: Verify queried domain against allowed whitelist
	if !s.isDomainAllowed(domain) {
		// Log unauthorized attempt / potential DNS tunneling
		_ = s.logger.LogDNS(audit.DNSRecord{
			Domain:    domain,
			QueryType: qtypeStr,
			Action:    "DENY",
			Reason:    "domain_not_whitelisted",
		})
		// Reply NXDOMAIN (RCODE 3) to neutralize data exfiltration
		s.sendNXDomain(query, header.ID, qnameLen, remoteAddr)
		return
	}

	// Authorized domain: perform host resolution outside sandbox boundary
	ctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", domain)
	if err != nil || len(ips) == 0 {
		s.sendNXDomain(query, header.ID, qnameLen, remoteAddr)
		return
	}

	var resolvedStrs []string
	var targetIPs []net.IP
	for _, ip := range ips {
		if !s.allowPrivateForTest {
			if blocked, _ := IsBlockedEgressIP(ip); blocked {
				continue
			}
		}
		resolvedStrs = append(resolvedStrs, ip.String())
		if qtype == 1 && ip.To4() != nil {
			targetIPs = append(targetIPs, ip.To4())
		} else if qtype == 28 && ip.To4() == nil && ip.To16() != nil {
			targetIPs = append(targetIPs, ip.To16())
		}
	}

	if len(resolvedStrs) == 0 {
		_ = s.logger.LogDNS(audit.DNSRecord{
			Domain:    domain,
			QueryType: qtypeStr,
			Action:    "DENY",
			Reason:    "resolved_to_restricted_ip",
		})
		s.sendNXDomain(query, header.ID, qnameLen, remoteAddr)
		return
	}

	_ = s.logger.LogDNS(audit.DNSRecord{
		Domain:      domain,
		QueryType:   qtypeStr,
		Action:      "ALLOW",
		Reason:      "whitelisted_domain",
		ResolvedIPs: resolvedStrs,
	})

	s.sendResponse(query, header.ID, qtype, targetIPs, remoteAddr)
}

func (s *DNSServer) isDomainAllowed(host string) bool {
	hostLower := strings.ToLower(strings.TrimSuffix(host, "."))

	s.domainMu.RLock()
	if s.allowedDomains[hostLower] {
		s.domainMu.RUnlock()
		return true
	}

	for _, rule := range s.domainRules {
		if config.MatchDomain(rule, hostLower) {
			s.domainMu.RUnlock()
			return true
		}
	}
	s.domainMu.RUnlock()

	// Dynamic capability grant prompt
	if s.promptHandler != nil {
		grant := s.promptHandler(hostLower)
		switch grant {
		case interactive.GrantOnce:
			return true
		case interactive.GrantSession:
			s.AddAllowedDomain(hostLower)
			return true
		case interactive.GrantPersist:
			s.AddAllowedDomain(hostLower)
			if s.configPath != "" {
				_ = config.AppendAllowedDomain(s.configPath, hostLower)
			}
			return true
		}
	}

	return false
}

func parseQuestion(data []byte) (domain string, qtype uint16, length int, err error) {
	var parts []string
	idx := 0

	for {
		if idx >= len(data) {
			return "", 0, 0, fmt.Errorf("malformed question")
		}
		labelLen := int(data[idx])
		idx++
		if labelLen == 0 {
			break
		}
		if idx+labelLen > len(data) {
			return "", 0, 0, fmt.Errorf("label length out of bounds")
		}
		parts = append(parts, string(data[idx:idx+labelLen]))
		idx += labelLen
	}

	if idx+4 > len(data) {
		return "", 0, 0, fmt.Errorf("question truncated before type and class")
	}

	qtype = binary.BigEndian.Uint16(data[idx : idx+2])
	// data[idx+2 : idx+4] is QCLASS (usually 1 for IN)
	totalQuestionLen := idx + 4

	return strings.Join(parts, "."), qtype, totalQuestionLen, nil
}

func (s *DNSServer) sendNXDomain(query []byte, id uint16, qLen int, remoteAddr net.Addr) {
	resp := make([]byte, 12+qLen)
	binary.BigEndian.PutUint16(resp[0:2], id)
	// Flags: QR=1 (response), AA=1, RD=1, RA=1, RCODE=3 (NXDomain) -> 0x8183
	binary.BigEndian.PutUint16(resp[2:4], 0x8183)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(resp[6:8], 0) // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	copy(resp[12:], query[12:12+qLen])
	_, _ = s.conn.WriteTo(resp, remoteAddr)
}

func (s *DNSServer) sendError(id uint16, rcode uint16, remoteAddr net.Addr) {
	resp := make([]byte, 12)
	binary.BigEndian.PutUint16(resp[0:2], id)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180|(rcode&0x0F))
	_, _ = s.conn.WriteTo(resp, remoteAddr)
}

func (s *DNSServer) sendResponse(query []byte, id uint16, qtype uint16, ips []net.IP, remoteAddr net.Addr) {
	qLen := len(query) - 12
	resp := make([]byte, 12+qLen)

	binary.BigEndian.PutUint16(resp[0:2], id)
	// Flags: QR=1, AA=0, RD=1, RA=1, RCODE=0 (NoError) -> 0x8180
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT

	copy(resp[12:], query[12:])

	anCount := 0
	for _, ip := range ips {
		var rdata []byte
		var rdType uint16
		if qtype == 1 && ip.To4() != nil {
			rdata = ip.To4()
			rdType = 1
		} else if qtype == 28 && ip.To4() == nil && ip.To16() != nil {
			rdata = ip.To16()
			rdType = 28
		} else {
			continue
		}

		// Answer Resource Record:
		// Pointer to question name (0xC00C)
		record := make([]byte, 12+len(rdata))
		binary.BigEndian.PutUint16(record[0:2], 0xC00C) // pointer to QNAME at byte 12
		binary.BigEndian.PutUint16(record[2:4], rdType) // TYPE
		binary.BigEndian.PutUint16(record[4:6], 1)      // CLASS IN
		binary.BigEndian.PutUint32(record[6:10], 60)    // TTL: 60s
		binary.BigEndian.PutUint16(record[10:12], uint16(len(rdata)))
		copy(record[12:], rdata)

		resp = append(resp, record...)
		anCount++
	}

	binary.BigEndian.PutUint16(resp[6:8], uint16(anCount)) // ANCOUNT
	_, _ = s.conn.WriteTo(resp, remoteAddr)
}
