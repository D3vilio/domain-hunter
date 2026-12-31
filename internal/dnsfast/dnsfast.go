package dnsfast

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Status represents the Stage-1 DNS classification for a domain.
type Status uint8

const (
	StatusTaken    Status = iota // NOERROR: domain has DNS records / delegation
	StatusNXDomain               // NXDOMAIN: not in TLD zone -> candidate for RDAP verification
	StatusServFail               // SERVFAIL across resolvers (usually lame delegation on registered domain)
	StatusError                  // Network timeout / refused after retries
)

func (s Status) String() string {
	switch s {
	case StatusTaken:
		return "TAKEN"
	case StatusNXDomain:
		return "NXDOMAIN"
	case StatusServFail:
		return "SERVFAIL"
	default:
		return "ERROR"
	}
}

// Result holds the DNS Stage-1 check result for a single domain.
type Result struct {
	Domain string
	Status Status
	RCode  uint8
}

// DefaultResolvers is a diverse pool of fast public recursive DNS resolvers.
var DefaultResolvers = []string{
	"1.1.1.1:53",
	"1.0.0.1:53",
	"8.8.8.8:53",
	"8.8.4.4:53",
	"9.9.9.9:53",
	"149.112.112.112:53",
	"208.67.222.222:53",
	"208.67.220.220:53",
	"94.140.14.14:53",
	"94.140.15.15:53",
	"76.76.2.0:53",
	"76.76.10.0:53",
}

// Config configures the fast UDP DNS scanner.
type Config struct {
	Resolvers        []string
	SocketsPerServer int
	Concurrency      int
	Timeout          time.Duration
	Retries          int
}

// DefaultConfig returns tuned settings capable of 3,000–10,000+ QPS.
func DefaultConfig() Config {
	return Config{
		Resolvers:        DefaultResolvers,
		SocketsPerServer: 2,
		Concurrency:      700,
		Timeout:          850 * time.Millisecond,
		Retries:          3,
	}
}

type pendingReq struct {
	domain string
	ch     chan dnsReply
}

type dnsReply struct {
	rcode uint8
}

type udpWorkerSocket struct {
	addr    string
	conn    *net.UDPConn
	nextID  atomic.Uint32
	mu      sync.Mutex
	pending map[uint16]pendingReq
	closed  atomic.Bool
}

func newUDPWorkerSocket(addr string) (*udpWorkerSocket, error) {
	raddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(2 * 1024 * 1024)
	_ = conn.SetWriteBuffer(2 * 1024 * 1024)

	s := &udpWorkerSocket{
		addr:    addr,
		conn:    conn,
		pending: make(map[uint16]pendingReq, 1024),
	}
	go s.readLoop()
	return s, nil
}

func (s *udpWorkerSocket) close() {
	if s.closed.CompareAndSwap(false, true) {
		_ = s.conn.Close()
		s.mu.Lock()
		for id, req := range s.pending {
			close(req.ch)
			delete(s.pending, id)
		}
		s.mu.Unlock()
	}
}

func (s *udpWorkerSocket) readLoop() {
	buf := make([]byte, 1500)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		id, rcode, qname, ok := ParseResponse(buf[:n])
		if !ok {
			continue
		}
		s.mu.Lock()
		req, exists := s.pending[id]
		if exists && (qname == "" || strings.EqualFold(qname, req.domain)) {
			delete(s.pending, id)
			s.mu.Unlock()
			select {
			case req.ch <- dnsReply{rcode: rcode}:
			default:
			}
		} else {
			s.mu.Unlock()
		}
	}
}

func (s *udpWorkerSocket) query(ctx context.Context, domain string, timeout time.Duration) (uint8, error) {
	if s.closed.Load() {
		return 0, errors.New("socket closed")
	}

	var id uint16
	ch := make(chan dnsReply, 1)

	s.mu.Lock()
	for i := 0; i < 16; i++ {
		cand := uint16(s.nextID.Add(1))
		if _, inUse := s.pending[cand]; !inUse {
			id = cand
			s.pending[id] = pendingReq{domain: domain, ch: ch}
			break
		}
	}
	if _, ok := s.pending[id]; !ok {
		s.mu.Unlock()
		return 0, errors.New("txid table saturated")
	}
	s.mu.Unlock()

	pkt, err := BuildNSQuery(id, domain)
	if err != nil {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return 0, err
	}

	if _, err := s.conn.Write(pkt); err != nil {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return 0, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case rep, ok := <-ch:
		if !ok {
			return 0, errors.New("socket closed")
		}
		return rep.rcode, nil
	case <-timer.C:
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return 0, context.DeadlineExceeded
	case <-ctx.Done():
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return 0, ctx.Err()
	}
}

// Scanner performs high-concurrency raw UDP DNS NS lookups across multiple resolvers.
type Scanner struct {
	cfg     Config
	sockets []*udpWorkerSocket
	rr      atomic.Uint64
}

// New probes resolvers and builds a ready-to-use high-speed DNS scanner.
func New(ctx context.Context, cfg Config) (*Scanner, error) {
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = DefaultResolvers
	}
	if cfg.SocketsPerServer <= 0 {
		cfg.SocketsPerServer = 2
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 800
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 1200 * time.Millisecond
	}
	if cfg.Retries < 0 {
		cfg.Retries = 2
	}

	healthy := probeResolvers(ctx, cfg.Resolvers)
	if len(healthy) == 0 {
		// Fall back to system resolvers from /etc/resolv.conf
		sysResolvers := readSystemResolvers()
		healthy = probeResolvers(ctx, sysResolvers)
	}
	if len(healthy) == 0 {
		return nil, fmt.Errorf("no reachable DNS resolvers found")
	}

	var sockets []*udpWorkerSocket
	for _, addr := range healthy {
		for i := 0; i < cfg.SocketsPerServer; i++ {
			sock, err := newUDPWorkerSocket(addr)
			if err == nil {
				sockets = append(sockets, sock)
			}
		}
	}
	if len(sockets) == 0 {
		return nil, fmt.Errorf("failed to open UDP sockets to resolvers")
	}

	return &Scanner{
		cfg:     cfg,
		sockets: sockets,
	}, nil
}

// Close releases all UDP sockets.
func (sc *Scanner) Close() {
	for _, s := range sc.sockets {
		s.close()
	}
}

// ActiveResolvers returns the deduplicated list of healthy resolvers in use.
func (sc *Scanner) ActiveResolvers() []string {
	seen := make(map[string]struct{})
	var out []string
	for _, s := range sc.sockets {
		if _, ok := seen[s.addr]; !ok {
			seen[s.addr] = struct{}{}
			out = append(out, s.addr)
		}
	}
	return out
}

// CheckOne performs an NS query with retries across different resolvers.
func (sc *Scanner) CheckOne(ctx context.Context, domain string) Result {
	n := uint64(len(sc.sockets))
	start := sc.rr.Add(1)
	var lastRCode uint8
	servFails := 0

	attempts := sc.cfg.Retries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if ctx.Err() != nil {
			return Result{Domain: domain, Status: StatusError}
		}
		// Jump across resolvers on retry so we don't hit the same server twice.
		idx := (start + uint64(attempt)*uint64(sc.cfg.SocketsPerServer)) % n
		rcode, err := sc.sockets[idx].query(ctx, domain, sc.cfg.Timeout)
		if err != nil {
			continue
		}
		lastRCode = rcode
		switch rcode {
		case 0: // NOERROR -> exists in zone
			return Result{Domain: domain, Status: StatusTaken, RCode: 0}
		case 3: // NXDOMAIN -> does not exist in zone (candidate!)
			return Result{Domain: domain, Status: StatusNXDomain, RCode: 3}
		case 2: // SERVFAIL -> could be lame delegation or transient error; retry once on another resolver
			servFails++
			if servFails >= 2 {
				return Result{Domain: domain, Status: StatusServFail, RCode: 2}
			}
		case 5: // REFUSED -> resolver rate-limited us, retry on another resolver
			continue
		default:
			continue
		}
	}

	if servFails > 0 {
		return Result{Domain: domain, Status: StatusServFail, RCode: 2}
	}
	return Result{Domain: domain, Status: StatusError, RCode: lastRCode}
}

// ScanStream checks all domains concurrently and invokes onResult for each completed domain.
func (sc *Scanner) ScanStream(ctx context.Context, domains []string, onResult func(Result)) {
	workers := sc.cfg.Concurrency
	if workers > len(domains) && len(domains) > 0 {
		workers = len(domains)
	}
	if workers <= 0 {
		return
	}

	jobs := make(chan string, workers*2)
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for dom := range jobs {
				if ctx.Err() != nil {
					return
				}
				res := sc.CheckOne(ctx, dom)
				onResult(res)
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, dom := range domains {
			select {
			case jobs <- dom:
			case <-ctx.Done():
				return
			}
		}
	}()

	wg.Wait()
}

func probeResolvers(ctx context.Context, addrs []string) []string {
	type probeRes struct {
		addr string
		ok   bool
	}
	ch := make(chan probeRes, len(addrs))
	for _, addr := range addrs {
		go func(a string) {
			sock, err := newUDPWorkerSocket(a)
			if err != nil {
				ch <- probeRes{addr: a, ok: false}
				return
			}
			defer sock.close()
			pCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
			defer cancel()
			rcode, err := sock.query(pCtx, "google.com", 700*time.Millisecond)
			ch <- probeRes{addr: a, ok: err == nil && rcode == 0}
		}(addr)
	}

	var healthy []string
	for i := 0; i < len(addrs); i++ {
		r := <-ch
		if r.ok {
			healthy = append(healthy, r.addr)
		}
	}
	return healthy
}

func readSystemResolvers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "nameserver ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && net.ParseIP(fields[1]) != nil && !strings.Contains(fields[1], ":") {
				out = append(out, fields[1]+":53")
			}
		}
	}
	return out
}

// BuildNSQuery builds a minimal RFC 1035 DNS NS query packet for domain.
func BuildNSQuery(id uint16, domain string) ([]byte, error) {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if len(domain) == 0 || len(domain) > 253 {
		return nil, fmt.Errorf("invalid domain: %q", domain)
	}

	// Header (12) + QNAME (len+2) + QTYPE (2) + QCLASS (2)
	pkt := make([]byte, 12, 12+len(domain)+6)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT = 1

	start := 0
	for i := 0; i <= len(domain); i++ {
		if i == len(domain) || domain[i] == '.' {
			labelLen := i - start
			if labelLen == 0 || labelLen > 63 {
				return nil, fmt.Errorf("invalid label in domain %q", domain)
			}
			pkt = append(pkt, byte(labelLen))
			pkt = append(pkt, domain[start:i]...)
			start = i + 1
		}
	}
	pkt = append(pkt, 0x00)       // Root label
	pkt = append(pkt, 0x00, 0x02) // QTYPE = NS (2)
	pkt = append(pkt, 0x00, 0x01) // QCLASS = IN (1)
	return pkt, nil
}

// ParseResponse decodes the transaction ID, RCODE, and echoed QNAME from a DNS reply packet.
func ParseResponse(pkt []byte) (id uint16, rcode uint8, qname string, ok bool) {
	if len(pkt) < 12 {
		return 0, 0, "", false
	}
	// QR bit must be set (response)
	if pkt[2]&0x80 == 0 {
		return 0, 0, "", false
	}
	id = binary.BigEndian.Uint16(pkt[0:2])
	rcode = pkt[3] & 0x0F

	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return id, rcode, "", true
	}

	// Decode QNAME starting at byte 12 (uncompressed in the question section).
	var sb strings.Builder
	pos := 12
	for pos < len(pkt) {
		l := int(pkt[pos])
		if l == 0 {
			break
		}
		// Compression pointer shouldn't appear in QNAME, bail gracefully
		if l&0xC0 != 0 {
			return id, rcode, "", true
		}
		pos++
		if pos+l > len(pkt) {
			return id, rcode, "", true
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(pkt[pos : pos+l])
		pos += l
	}
	return id, rcode, sb.String(), true
}
