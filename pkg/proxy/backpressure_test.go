package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/interactive"
)

func TestEgressProxy_OverloadRejectionBurst(t *testing.T) {
	const (
		maxConns  = 4
		burstSize = 12
	)
	p, err := NewWithOptions(Options{
		MaxConns:     maxConns,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	defer func() { _ = p.Close() }()

	addr := fmt.Sprintf("127.0.0.1:%d", p.Port())
	held := make([]net.Conn, 0, maxConns)
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < maxConns; i++ {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("dial held %d: %v", i, err)
		}
		if _, err := c.Write([]byte("GET http://blocked.example/")); err != nil {
			_ = c.Close()
			t.Fatalf("write held %d: %v", i, err)
		}
		held = append(held, c)
	}

	probeReq := []byte("GET http://blocked.example/ HTTP/1.1\r\nHost: blocked.example\r\nConnection: close\r\n\r\n")
	deadline := time.Now().Add(time.Second)
	satTicker := time.NewTicker(10 * time.Millisecond)
	defer satTicker.Stop()
	for {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			break
		}
		_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = c.Write(probeReq)
		_, rErr := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if rErr != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy did not saturate at maxConns=%d", maxConns)
		}
		<-satTicker.C
	}
	before := p.RejectedConns()

	var wg sync.WaitGroup
	rejected := make(chan bool, burstSize)
	for i := 0; i < burstSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", addr, time.Second)
			if err != nil {
				rejected <- true
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = c.Write(probeReq)
			_, rErr := bufio.NewReader(c).ReadString('\n')
			rejected <- (rErr != nil)
		}()
	}
	wg.Wait()
	close(rejected)

	shedCount := 0
	for r := range rejected {
		if r {
			shedCount++
		}
	}
	if shedCount != burstSize {
		t.Fatalf("expected all %d burst clients rejected, got %d", burstSize, shedCount)
	}
	if got := p.RejectedConns() - before; got < burstSize {
		t.Fatalf("expected at least %d newly rejected connections, got %d", burstSize, got)
	}

	// Release held slots and confirm normal 403 policy handling resumes.
	for _, c := range held {
		_ = c.Close()
	}
	held = nil

	recoverDeadline := time.Now().Add(time.Second)
	recTicker := time.NewTicker(10 * time.Millisecond)
	defer recTicker.Stop()
	for {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("recovery dial: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write(probeReq)
		line, rErr := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if rErr == nil && strings.Contains(line, "403 Forbidden") {
			break
		}
		if time.Now().After(recoverDeadline) {
			t.Fatalf("proxy did not recover after releasing slots: line=%q err=%v", line, rErr)
		}
		<-recTicker.C
	}
}

func TestEgressProxy_IdleClientAndTunnelDeadlinesExpire(t *testing.T) {
	// 1. Silent HTTP client expires at ReadTimeout.
	p, err := NewWithOptions(Options{
		ReadTimeout:       120 * time.Millisecond,
		WriteTimeout:      500 * time.Millisecond,
		TunnelIdleTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	defer func() { _ = p.Close() }()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()), time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, rErr := bufio.NewReader(conn).ReadString('\n'); rErr == nil {
		_ = conn.Close()
		t.Fatalf("expected silent HTTP client to be closed at ReadTimeout")
	}
	_ = conn.Close()

	// 2. Idle CONNECT tunnel must also expire at TunnelIdleTimeout (never cleared to zero).
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()
	upTCP, ok := upstream.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected *net.TCPAddr, got %T", upstream.Addr())
	}
	upPort := upTCP.Port
	upDone := make(chan struct{})
	stopUp := make(chan struct{})
	go func() {
		defer close(upDone)
		c, aErr := upstream.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		buf := make([]byte, 4096)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Read(buf)
		// Stay silent so the proxy tunnel hits TunnelIdleTimeout.
		select {
		case <-stopUp:
		case <-time.After(2 * time.Second):
		}
	}()

	tp, err := NewWithOptions(Options{
		AllowedDomains:          []string{"127.0.0.1"},
		AllowedConnectPorts:     []int{upPort},
		AllowPrivateIPsForTests: true,
		ReadTimeout:             200 * time.Millisecond,
		WriteTimeout:            500 * time.Millisecond,
		TunnelIdleTimeout:       150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWithOptions tunnel proxy: %v", err)
	}
	defer func() { _ = tp.Close() }()

	tc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tp.Port()), time.Second)
	if err != nil {
		t.Fatalf("dial tunnel proxy: %v", err)
	}
	defer func() { _ = tc.Close() }()

	req := fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", upPort, upPort)
	if _, wErr := tc.Write([]byte(req)); wErr != nil {
		t.Fatalf("write CONNECT: %v", wErr)
	}
	r := bufio.NewReader(tc)
	status, err := r.ReadString('\n')
	if err != nil || !strings.Contains(status, "200 Connection Established") {
		t.Fatalf("expected 200 Connection Established, got %q (err=%v)", status, err)
	}
	// Drain blank header line.
	if _, err = r.ReadString('\n'); err != nil {
		t.Fatalf("drain CONNECT header: %v", err)
	}

	tlsConn := tls.Client(tc, &tls.Config{InsecureSkipVerify: true})
	_ = tlsConn.SetDeadline(time.Now().Add(time.Second))
	start := time.Now()
	if err = tlsConn.Handshake(); err == nil {
		t.Fatalf("expected idle CONNECT tunnel handshake to terminate at TunnelIdleTimeout")
	}
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("CONNECT tunnel took too long to expire (%v); deadline may have been cleared", elapsed)
	}
	close(stopUp)
	_ = upstream.Close()
	<-upDone

	// 3. Silent post-CONNECT client (no TLS ClientHello) must expire at ReadTimeout in peekTLSClientHelloSNI.
	silentUp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent mock upstream: %v", err)
	}
	defer func() { _ = silentUp.Close() }()
	silentTCP, ok := silentUp.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected *net.TCPAddr, got %T", silentUp.Addr())
	}
	silentPort := silentTCP.Port
	silentDone := make(chan struct{})
	stopSilent := make(chan struct{})
	go func() {
		defer close(silentDone)
		c, aErr := silentUp.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		select {
		case <-stopSilent:
		case <-time.After(time.Second):
		}
	}()

	sp, err := NewWithOptions(Options{
		AllowedDomains:          []string{"127.0.0.1"},
		AllowedConnectPorts:     []int{silentPort},
		AllowPrivateIPsForTests: true,
		ReadTimeout:             150 * time.Millisecond,
		WriteTimeout:            500 * time.Millisecond,
		TunnelIdleTimeout:       500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWithOptions silent CONNECT proxy: %v", err)
	}
	defer func() { _ = sp.Close() }()

	sc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", sp.Port()), time.Second)
	if err != nil {
		t.Fatalf("dial silent CONNECT proxy: %v", err)
	}
	defer func() { _ = sc.Close() }()
	if _, wErr := fmt.Fprintf(sc, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", silentPort, silentPort); wErr != nil {
		t.Fatalf("write silent CONNECT: %v", wErr)
	}
	sr := bufio.NewReader(sc)
	st, err := sr.ReadString('\n')
	if err != nil || !strings.Contains(st, "200 Connection Established") {
		t.Fatalf("expected 200 Connection Established, got %q (err=%v)", st, err)
	}
	if _, err := sr.ReadString('\n'); err != nil {
		t.Fatalf("drain silent CONNECT header: %v", err)
	}
	// Send nothing — peekTLSClientHelloSNI must close sc at ReadTimeout (150ms), well before TunnelIdleTimeout (500ms).
	_ = sc.SetReadDeadline(time.Now().Add(time.Second))
	peekStart := time.Now()
	buf := make([]byte, 16)
	if n, rErr := sr.Read(buf); rErr == nil || n > 0 {
		t.Fatalf("expected silent post-CONNECT client closed at ReadTimeout, got n=%d err=%v", n, rErr)
	}
	if elapsed := time.Since(peekStart); elapsed > 450*time.Millisecond {
		t.Fatalf("silent post-CONNECT peekTLSClientHelloSNI took %v; expected ReadTimeout ~150ms", elapsed)
	}
	close(stopSilent)
	_ = silentUp.Close()
	<-silentDone
}

func TestEgressProxy_UnidirectionalStreamSurvivesIdleTimeout(t *testing.T) {
	const (
		idleTimeout = 150 * time.Millisecond
		chunks      = 8
		chunkDelay  = 45 * time.Millisecond // 8 * 45ms = 360ms > 2 * idleTimeout
	)
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()
	upTCP, ok := upstream.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected *net.TCPAddr, got %T", upstream.Addr())
	}
	upPort := upTCP.Port
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		c, aErr := upstream.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		hello := make([]byte, 4096)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, rErr := c.Read(hello); rErr != nil {
			return
		}
		chunkTicker := time.NewTicker(chunkDelay)
		defer chunkTicker.Stop()
		for i := 0; i < chunks; i++ {
			<-chunkTicker.C
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			if _, wErr := fmt.Fprintf(c, "chunk-%d\n", i); wErr != nil {
				return
			}
		}
	}()

	p, err := NewWithOptions(Options{
		AllowedDomains:          []string{"127.0.0.1"},
		AllowedConnectPorts:     []int{upPort},
		AllowPrivateIPsForTests: true,
		ReadTimeout:             500 * time.Millisecond,
		WriteTimeout:            500 * time.Millisecond,
		TunnelIdleTimeout:       idleTimeout,
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	defer func() { _ = p.Close() }()

	tc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()), time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = tc.Close() }()

	if _, wErr := fmt.Fprintf(tc, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", upPort, upPort); wErr != nil {
		t.Fatalf("write CONNECT: %v", wErr)
	}
	r := bufio.NewReader(tc)
	status, err := r.ReadString('\n')
	if err != nil || !strings.Contains(status, "200 Connection Established") {
		t.Fatalf("expected 200 Connection Established, got %q (err=%v)", status, err)
	}
	if _, err := r.ReadString('\n'); err != nil {
		t.Fatalf("drain CONNECT header: %v", err)
	}

	// Send a minimal synthetic TLS ClientHello (SNI=127.0.0.1) so peekTLSClientHelloSNI passes,
	// then send zero further bytes upstream while receiving 8 chunks over 360ms (> 2 * idleTimeout).
	hello := buildSyntheticTLSClientHello("127.0.0.1")
	if _, wErr := tc.Write(hello); wErr != nil {
		t.Fatalf("write synthetic ClientHello: %v", wErr)
	}
	_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < chunks; i++ {
		line, rErr := r.ReadString('\n')
		want := fmt.Sprintf("chunk-%d\n", i)
		if rErr != nil || line != want {
			t.Fatalf("chunk %d failed (unidirectional stream closed prematurely?): got %q (err=%v), want %q", i, line, rErr, want)
		}
	}
	_ = upstream.Close()
	<-upDone
}

func buildSyntheticTLSClientHello(sni string) []byte {
	nameBytes := []byte(sni)
	// server_name extension payload: list_len(2) + type(1)=0 + name_len(2) + name
	sniExtData := make([]byte, 5+len(nameBytes))
	binary.BigEndian.PutUint16(sniExtData[0:2], uint16(3+len(nameBytes)))
	sniExtData[2] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniExtData[3:5], uint16(len(nameBytes)))
	copy(sniExtData[5:], nameBytes)

	// extension header: type(2)=0x0000 + len(2) + data
	ext := make([]byte, 4+len(sniExtData))
	binary.BigEndian.PutUint16(ext[0:2], 0x0000)
	binary.BigEndian.PutUint16(ext[2:4], uint16(len(sniExtData)))
	copy(ext[4:], sniExtData)

	// ClientHello body: legacy_version(2) + random(32) + session_id_len(1) + cipher_suites(4) + compression(2) + ext_len(2) + ext
	body := make([]byte, 0, 43+len(ext))
	body = append(body, 0x03, 0x03) // TLS 1.2 legacy version
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)       // session_id length = 0
	body = append(body, 0x00, 0x02) // cipher suites length = 2
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00) // compression methods: null
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(ext)))
	body = append(body, extLen...)
	body = append(body, ext...)

	// Handshake header: msg_type(1)=1 + length(3) + body
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS record header: type(1)=0x16 + version(2)=0x0301 + length(2) + hs
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestDNSServer_OverloadRejectionBurst(t *testing.T) {
	const (
		maxDNS    = 2
		burstSize = 10
	)
	entered := make(chan struct{}, maxDNS)
	release := make(chan struct{})

	srv, err := NewDNSServerWithOptions(DNSOptions{
		AllowedDomains: map[string]bool{},
		Logger:         &audit.NopLogger{},
		MaxConcurrency: maxDNS,
		ReadTimeout:    100 * time.Millisecond,
		PromptHandler: func(domain string) interactive.Grant {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			return interactive.GrantDeny
		},
	})
	if err != nil {
		t.Fatalf("NewDNSServerWithOptions: %v", err)
	}
	defer func() { _ = srv.Close() }()

	dnsAddr := fmt.Sprintf("127.0.0.1:%d", srv.Port())
	var heldWg sync.WaitGroup
	for i := 0; i < maxDNS; i++ {
		heldWg.Add(1)
		go func(id int) {
			defer heldWg.Done()
			_, _ = queryRawDNS(dnsAddr, fmt.Sprintf("hold-%d.example", id))
		}(i)
	}
	for i := 0; i < maxDNS; i++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			close(release)
			t.Fatalf("timed out waiting for DNS slot %d to fill", i)
		}
	}

	// Burst N=10 extra concurrent queries (12 total >= N=8+): every excess query gets SERVFAIL (rcode 2).
	var burstWg sync.WaitGroup
	servfailCount := make(chan bool, burstSize)
	for i := 0; i < burstSize; i++ {
		burstWg.Add(1)
		go func(id int) {
			defer burstWg.Done()
			resp, qErr := queryRawDNS(dnsAddr, fmt.Sprintf("burst-%d.example", id))
			if qErr != nil {
				servfailCount <- false
				return
			}
			servfailCount <- ((resp.Flags & 0x000F) == 2)
		}(i)
	}
	burstWg.Wait()
	close(servfailCount)

	gotServfail := 0
	for ok := range servfailCount {
		if ok {
			gotServfail++
		}
	}
	if gotServfail != burstSize {
		close(release)
		t.Fatalf("expected all %d burst DNS queries to return SERVFAIL, got %d", burstSize, gotServfail)
	}
	if got := srv.RejectedQueries(); got != burstSize {
		close(release)
		t.Fatalf("expected RejectedQueries=%d, got %d", burstSize, got)
	}

	// Verify raw SERVFAIL packet satisfies zero-amplification 12-byte invariant (QR=1, QD=0, AN=0, RCODE=2, matching TXID).
	rawQuery := buildRawDNSQuery(0x4242, "amplification-check.example")
	rawConn, err := net.DialTimeout("udp", dnsAddr, time.Second)
	if err != nil {
		close(release)
		t.Fatalf("dial raw udp: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	_ = rawConn.SetDeadline(time.Now().Add(time.Second))
	if _, err = rawConn.Write(rawQuery); err != nil {
		close(release)
		t.Fatalf("write raw udp query: %v", err)
	}
	respBuf := make([]byte, 128)
	n, err := rawConn.Read(respBuf)
	if err != nil {
		close(release)
		t.Fatalf("read raw udp SERVFAIL: %v", err)
	}
	if n != 12 || n > len(rawQuery) {
		close(release)
		t.Fatalf("expected 12-byte zero-amplification SERVFAIL (query=%d bytes), got %d bytes", len(rawQuery), n)
	}
	txID := binary.BigEndian.Uint16(respBuf[0:2])
	flags := binary.BigEndian.Uint16(respBuf[2:4])
	qdCount := binary.BigEndian.Uint16(respBuf[4:6])
	anCount := binary.BigEndian.Uint16(respBuf[6:8])
	if txID != 0x4242 || (flags&0x8000) == 0 || (flags&0x000F) != 2 || qdCount != 0 || anCount != 0 {
		close(release)
		t.Fatalf("unexpected SERVFAIL header: txid=%#x flags=%#x qd=%d an=%d", txID, flags, qdCount, anCount)
	}

	close(release)
	heldWg.Wait()

	// Verify normal recovery (NXDOMAIN rcode 3).
	resp, err := queryRawDNS(dnsAddr, "after.example")
	if err != nil {
		t.Fatalf("recovery DNS query failed: %v", err)
	}
	if rcode := resp.Flags & 0x000F; rcode != 3 {
		t.Fatalf("expected NXDOMAIN (rcode 3) after recovery, got %d", rcode)
	}
}

func buildRawDNSQuery(id uint16, domain string) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00, 0x00, 0x01, 0x00, 0x01) // QTYPE=A, QCLASS=IN
	return pkt
}

func TestEgressProxy_StalledUpstreamBodyReleasesSlot(t *testing.T) {
	const (
		maxConns    = 2
		readTimeout = 150 * time.Millisecond
	)
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stalling upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()
	upTCP, ok := upstream.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected *net.TCPAddr, got %T", upstream.Addr())
	}
	upPort := upTCP.Port
	var upWg sync.WaitGroup
	stopUp := make(chan struct{})
	upWg.Add(1)
	go func() {
		defer upWg.Done()
		for {
			c, aErr := upstream.Accept()
			if aErr != nil {
				return
			}
			upWg.Add(1)
			go func(conn net.Conn) {
				defer upWg.Done()
				defer func() { _ = conn.Close() }()
				_, _ = bufio.NewReader(conn).ReadString('\n')
				// Send headers claiming 1024 bytes, then stall indefinitely without sending the body.
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n"))
				select {
				case <-stopUp:
				case <-time.After(5 * time.Second):
				}
			}(c)
		}
	}()
	defer func() {
		close(stopUp)
		_ = upstream.Close()
		upWg.Wait()
	}()

	p, err := NewWithOptions(Options{
		AllowedDomains:          []string{"127.0.0.1"},
		AllowPrivateIPsForTests: true,
		MaxConns:                maxConns,
		ReadTimeout:             readTimeout,
		WriteTimeout:            500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	defer func() { _ = p.Close() }()

	addr := fmt.Sprintf("127.0.0.1:%d", p.Port())
	req := fmt.Sprintf("GET http://127.0.0.1:%d/stall HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", upPort, upPort)

	var clientWg sync.WaitGroup
	done := make(chan time.Duration, maxConns)
	for i := 0; i < maxConns; i++ {
		clientWg.Add(1)
		go func() {
			defer clientWg.Done()
			start := time.Now()
			c, dErr := net.DialTimeout("tcp", addr, time.Second)
			if dErr != nil {
				done <- time.Since(start)
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Write([]byte(req))
			_, _ = io.Copy(io.Discard, c)
			done <- time.Since(start)
		}()
	}
	clientWg.Wait()
	close(done)
	for elapsed := range done {
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("stalled upstream body held proxy slot for %v; expected abort near ReadTimeout=%v", elapsed, readTimeout)
		}
	}

	// Confirm slots were released and a subsequent request is handled cleanly.
	probe, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("post-stall probe dial: %v", err)
	}
	defer func() { _ = probe.Close() }()
	_ = probe.SetDeadline(time.Now().Add(time.Second))
	_, _ = probe.Write([]byte("GET http://blocked.example/ HTTP/1.1\r\nHost: blocked.example\r\nConnection: close\r\n\r\n"))
	line, err := bufio.NewReader(probe).ReadString('\n')
	if err != nil || !strings.Contains(line, "403 Forbidden") {
		t.Fatalf("expected 403 Forbidden after stalled upstream slots released, got %q (err=%v)", line, err)
	}
}

func TestEgressProxy_CloseUnblocksIdleClientPromptly(t *testing.T) {
	p, err := NewWithOptions(Options{
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		TunnelIdleTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()), time.Second)
	if err != nil {
		_ = p.Close()
		t.Fatalf("dial idle client: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Allow real OS TCP accept loop to hand the connection to handleConnection before Close().
	time.Sleep(30 * time.Millisecond)

	start := time.Now()
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("EgressProxy.Close() took %v with silent client; expected < 500ms", elapsed)
	}
}
