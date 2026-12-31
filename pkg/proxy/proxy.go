// Package proxy provides an in-process, lightweight HTTP/HTTPS forward proxy
// that filters outbound requests against verified package registry domains (V-02/V-08).
package proxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/bonjoski/airlock/pkg/audit"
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

	allowed, rules := buildProxyDomainRules(opts.AllowedDomains)
	maxConns, maxDNS, readTimeout, writeTimeout, tunnelIdleTimeout := normalizeProxyTimeouts(opts)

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

	connectPorts := buildAllowedConnectPorts(opts.AllowedConnectPorts)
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

func buildProxyDomainRules(extra []string) (map[string]bool, []string) {
	allowed := make(map[string]bool, len(DefaultAllowedRegistries)+len(extra))
	var rules []string
	for _, domain := range DefaultAllowedRegistries {
		lower := strings.ToLower(domain)
		allowed[lower] = true
		rules = append(rules, lower)
	}
	for _, domain := range extra {
		if trimmed := strings.ToLower(strings.TrimSpace(domain)); trimmed != "" {
			allowed[trimmed] = true
			rules = append(rules, trimmed)
		}
	}
	return allowed, rules
}

func normalizeProxyTimeouts(opts Options) (maxConns, maxDNS int, readTimeout, writeTimeout, tunnelIdleTimeout time.Duration) {
	maxConns = opts.MaxConns
	if maxConns <= 0 {
		maxConns = DefaultMaxProxyConns
	}
	maxDNS = opts.MaxDNSConcurrency
	if maxDNS <= 0 {
		maxDNS = DefaultMaxDNSConcurrency
	}
	readTimeout = opts.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultProxyReadTimeout
	}
	writeTimeout = opts.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultProxyWriteTimeout
	}
	tunnelIdleTimeout = opts.TunnelIdleTimeout
	if tunnelIdleTimeout <= 0 {
		tunnelIdleTimeout = DefaultTunnelIdleTimeout
	}
	return maxConns, maxDNS, readTimeout, writeTimeout, tunnelIdleTimeout
}

func buildAllowedConnectPorts(ports []int) map[int]bool {
	connectPorts := make(map[int]bool)
	if len(ports) == 0 {
		connectPorts[443] = true
		return connectPorts
	}
	for _, cp := range ports {
		if cp > 0 && cp <= 65535 {
			connectPorts[cp] = true
		}
	}
	return connectPorts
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
