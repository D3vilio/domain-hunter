package rdap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Status is the authoritative RDAP availability status.
type Status uint8

const (
	StatusAvailable Status = iota // HTTP 404 from authoritative RDAP server -> unregistered
	StatusTaken                   // HTTP 200 -> registered
	StatusUnknown                 // Rate-limited, unsupported TLD, or network error
)

func (s Status) String() string {
	switch s {
	case StatusAvailable:
		return "AVAILABLE"
	case StatusTaken:
		return "TAKEN"
	default:
		return "UNKNOWN"
	}
}

// Info contains authoritative RDAP verification details for a domain.
type Info struct {
	Domain     string
	TLD        string
	Status     Status
	EPPStatus  []string
	ExpiresAt  string
	CreatedAt  string
	StatusCode int
	Note       string // e.g. "DNS-only" when a ccTLD has no public RDAP server
	Error      string
}

// AllowedTLDs is the exact ordered list of 24 saved domain extensions.
var AllowedTLDs = []string{
	"com", "net", "org", "pro",
	"asia", "bet", "blue", "casa", "club", "fyi",
	"gratis", "gripe", "irish", "kim", "lighting", "llc",
	"one", "pet", "pink", "red", "rip", "sarl", "uno", "vip",
}

// Official authoritative RDAP endpoints for all 24 saved TLDs.
var allowedEndpoints = map[string]string{
	"llc":      "https://rdap.identitydigital.services/rdap/",
	"asia":     "https://rdap.identitydigital.services/rdap/",
	"bet":      "https://rdap.identitydigital.services/rdap/",
	"blue":     "https://rdap.identitydigital.services/rdap/",
	"casa":     "https://rdap.nic.casa/",
	"club":     "https://rdap.nic.club/",
	"com":      "https://rdap.verisign.com/com/v1/",
	"fyi":      "https://rdap.identitydigital.services/rdap/",
	"gratis":   "https://rdap.identitydigital.services/rdap/",
	"gripe":    "https://rdap.identitydigital.services/rdap/",
	"irish":    "https://rdap.identitydigital.services/rdap/",
	"kim":      "https://rdap.identitydigital.services/rdap/",
	"lighting": "https://rdap.identitydigital.services/rdap/",
	"one":      "https://rdap.nic.one/",
	"org":      "https://rdap.publicinterestregistry.org/rdap/",
	"pet":      "https://rdap.identitydigital.services/rdap/",
	"pink":     "https://rdap.identitydigital.services/rdap/",
	"red":      "https://rdap.identitydigital.services/rdap/",
	"rip":      "https://rdap.identitydigital.services/rdap/",
	"sarl":     "https://rdap.identitydigital.services/rdap/",
	"uno":      "https://rdap.radix.host/rdap/",
	"vip":      "https://rdap.nic.vip/",
	"pro":      "https://rdap.identitydigital.services/rdap/",
	"net":      "https://rdap.verisign.com/net/v1/",
}

// Popular extra TLDs pre-seeded for /checkall (IANA bootstrap loads all others dynamically).
var extraEndpoints = map[string]string{
	"dev":  "https://pubapi.registry.google/rdap/",
	"app":  "https://pubapi.registry.google/rdap/",
	"ai":   "https://rdap.identitydigital.services/rdap/",
	"io":   "https://rdap.identitydigital.services/rdap/",
	"cool": "https://rdap.identitydigital.services/rdap/",
	"co":   "https://rdap.registry.co/rdap/",
	"xyz":  "https://rdap.centralnic.com/xyz/",
	"me":   "https://rdap.identitydigital.services/rdap/",
	"sh":   "https://rdap.identitydigital.services/rdap/",
	"cc":   "https://tld-rdap.verisign.com/cc/v1/",
	"tv":   "https://rdap.nic.tv/",
}

// IsAllowedTLD reports whether tld (with or without leading dot) is one of the 24 saved extensions.
func IsAllowedTLD(tld string) bool {
	tld = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), "."))
	_, ok := allowedEndpoints[tld]
	return ok
}

// AllowedTLDsFormatted returns a comma-separated dotted list like ".com, .net, ...".
func AllowedTLDsFormatted() string {
	parts := make([]string, len(AllowedTLDs))
	for i, t := range AllowedTLDs {
		parts[i] = "." + t
	}
	return strings.Join(parts, ", ")
}

// RegistryHostForTLD returns the RDAP hostname for a TLD (used to spread requests across registries).
func RegistryHostForTLD(tld string) string {
	tld = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), "."))
	ep := allowedEndpoints[tld]
	if ep == "" {
		ep = extraEndpoints[tld]
	}
	if ep == "" {
		return tld
	}
	if u, err := url.Parse(ep); err == nil && u.Host != "" {
		return u.Host
	}
	return tld
}

// Config configures the RDAP verifier.
type Config struct {
	Concurrency int           // Max global concurrent HTTP requests (default: 24)
	RatePerSec  float64       // Default per-host token-bucket requests/sec (default: 12)
	Timeout     time.Duration // Per-request timeout (default: 8s)
	MaxRetries  int           // Retries on 429 / 5xx (default: 3)
}

// DefaultConfig returns fast, polite per-host defaults avoiding 429 bursts.
func DefaultConfig() Config {
	return Config{
		Concurrency: 24,
		RatePerSec:  12,
		Timeout:     8 * time.Second,
		MaxRetries:  3,
	}
}

type hostLimiter struct {
	sem          chan struct{}
	mu           sync.Mutex
	nextToken    time.Time
	blockedUntil time.Time
	interval     time.Duration
}

func newHostLimiter(ratePerSec float64, maxConc int) *hostLimiter {
	if ratePerSec <= 0 {
		ratePerSec = 10
	}
	if maxConc <= 0 {
		maxConc = 4
	}
	return &hostLimiter{
		sem:      make(chan struct{}, maxConc),
		interval: time.Duration(float64(time.Second) / ratePerSec),
	}
}

func (hl *hostLimiter) isBlocked() bool {
	hl.mu.Lock()
	defer hl.mu.Unlock()
	return time.Now().Before(hl.blockedUntil)
}

func (hl *hostLimiter) tripCircuit(d time.Duration) {
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	if d < 15*time.Second {
		d = 15 * time.Second
	}
	hl.mu.Lock()
	target := time.Now().Add(d)
	if hl.blockedUntil.Before(target) {
		hl.blockedUntil = target
	}
	hl.mu.Unlock()
}

func (hl *hostLimiter) acquire(ctx context.Context) error {
	if hl.isBlocked() {
		return errHostRateLimited
	}
	select {
	case hl.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}

	hl.mu.Lock()
	if time.Now().Before(hl.blockedUntil) {
		hl.mu.Unlock()
		<-hl.sem
		return errHostRateLimited
	}
	now := time.Now()
	if hl.nextToken.Before(now) {
		hl.nextToken = now
	}
	wait := hl.nextToken.Sub(now)
	hl.nextToken = hl.nextToken.Add(hl.interval)
	hl.mu.Unlock()

	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		<-hl.sem
		return ctx.Err()
	}
}

func (hl *hostLimiter) release() {
	<-hl.sem
}

// throttle pushes back nextToken for this host after a brief HTTP 429.
func (hl *hostLimiter) throttle(d time.Duration) {
	hl.mu.Lock()
	target := time.Now().Add(d)
	if hl.nextToken.Before(target) {
		hl.nextToken = target
	}
	hl.mu.Unlock()
}

var errHostRateLimited = fmt.Errorf("RDAP rate-limited")

// Verifier verifies domain availability against official registry RDAP servers
// with per-registry rate limiting, circuit breaking, and IANA bootstrap support.
type Verifier struct {
	cfg    Config
	client *http.Client
	sem    chan struct{}

	limMu    sync.Mutex
	limiters map[string]*hostLimiter

	epMu        sync.RWMutex
	allEps      map[string]string
	bootFetched bool
}

// New creates a new RDAP verifier with per-host rate limiting.
func New(cfg Config) *Verifier {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 24
	}
	if cfg.RatePerSec <= 0 {
		cfg.RatePerSec = 12
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8 * time.Second
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 2
	}

	tr := &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		MaxConnsPerHost:     16,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   true,
	}

	eps := make(map[string]string, len(allowedEndpoints)+len(extraEndpoints))
	for k, v := range allowedEndpoints {
		eps[k] = v
	}
	for k, v := range extraEndpoints {
		if _, exists := eps[k]; !exists {
			eps[k] = v
		}
	}

	return &Verifier{
		cfg: cfg,
		client: &http.Client{
			Transport: tr,
			Timeout:   cfg.Timeout,
		},
		sem:      make(chan struct{}, cfg.Concurrency),
		limiters: make(map[string]*hostLimiter),
		allEps:   eps,
	}
}

// IsHostThrottled reports whether the RDAP host for a TLD currently has an active 429 circuit breaker.
func (v *Verifier) IsHostThrottled(tld string) bool {
	host := RegistryHostForTLD(tld)
	v.limMu.Lock()
	hl, ok := v.limiters[host]
	v.limMu.Unlock()
	return ok && hl.isBlocked()
}

func (v *Verifier) limiterForHost(host string) *hostLimiter {
	v.limMu.Lock()
	defer v.limMu.Unlock()
	if hl, ok := v.limiters[host]; ok {
		return hl
	}

	// Tune known registry hosts so we stay fast without triggering Cloudflare 1015 / HTTP 429 bans.
	rate := v.cfg.RatePerSec
	conc := 6
	switch host {
	case "rdap.verisign.com":
		rate = 20
		conc = 10
	case "rdap.identitydigital.services":
		// Identity Digital sits behind strict Cloudflare 1015 limits; keep requests gentle.
		rate = 3
		conc = 2
	case "rdap.nic.casa", "rdap.nic.club", "rdap.nic.one", "rdap.nic.vip", "rdap.radix.host":
		rate = 10
		conc = 5
	}

	hl := newHostLimiter(rate, conc)
	v.limiters[host] = hl
	return hl
}

func (v *Verifier) endpointForAnyTLD(ctx context.Context, tld string) (string, error) {
	tld = strings.ToLower(strings.TrimPrefix(tld, "."))
	v.epMu.RLock()
	ep, ok := v.allEps[tld]
	fetched := v.bootFetched
	v.epMu.RUnlock()
	if ok {
		return ep, nil
	}
	if !fetched {
		_ = v.loadIANABootstrap(ctx)
		v.epMu.RLock()
		ep, ok = v.allEps[tld]
		v.epMu.RUnlock()
		if ok {
			return ep, nil
		}
	}
	return "", fmt.Errorf("no public RDAP server for .%s", tld)
}

func (v *Verifier) loadIANABootstrap(ctx context.Context) error {
	v.epMu.Lock()
	if v.bootFetched {
		v.epMu.Unlock()
		return nil
	}
	v.bootFetched = true
	v.epMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://data.iana.org/rdap/dns.json", nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "domain-hunter/1.0")
	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("IANA bootstrap HTTP %d", resp.StatusCode)
	}

	var doc struct {
		Services [][][]string `json:"services"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}

	v.epMu.Lock()
	defer v.epMu.Unlock()
	for _, svc := range doc.Services {
		if len(svc) < 2 || len(svc[1]) == 0 {
			continue
		}
		baseURL := svc[1][0]
		if !strings.HasSuffix(baseURL, "/") {
			baseURL += "/"
		}
		for _, tld := range svc[0] {
			tld = strings.ToLower(tld)
			if _, exists := v.allEps[tld]; !exists {
				v.allEps[tld] = baseURL
			}
		}
	}
	return nil
}

// Check verifies a single domain strictly against the 24 saved TLDs.
func (v *Verifier) Check(ctx context.Context, domain string) Info {
	return v.checkWithPolicy(ctx, domain, true)
}

// CheckAny verifies a single domain against ANY TLD using official IANA RDAP bootstrap.
func (v *Verifier) CheckAny(ctx context.Context, domain string) Info {
	return v.checkWithPolicy(ctx, domain, false)
}

func (v *Verifier) checkWithPolicy(ctx context.Context, domain string, strict24 bool) Info {
	domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	idx := strings.LastIndexByte(domain, '.')
	if idx <= 0 || idx == len(domain)-1 {
		return Info{Domain: domain, Status: StatusUnknown, Error: "invalid domain"}
	}
	tld := domain[idx+1:]

	var baseURL string
	if strict24 {
		ep, ok := allowedEndpoints[tld]
		if !ok {
			return Info{
				Domain: domain,
				TLD:    tld,
				Status: StatusUnknown,
				Error:  fmt.Sprintf(".%s is not in the 24 saved extensions", tld),
			}
		}
		baseURL = ep
	} else {
		ep, err := v.endpointForAnyTLD(ctx, tld)
		if err != nil {
			return Info{
				Domain: domain,
				TLD:    tld,
				Status: StatusUnknown,
				Error:  err.Error(),
			}
		}
		baseURL = ep
	}

	host := tld
	if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
		host = u.Host
	}
	hl := v.limiterForHost(host)
	if hl.isBlocked() {
		return Info{Domain: domain, TLD: tld, Status: StatusUnknown, StatusCode: http.StatusTooManyRequests, Error: "HTTP 429"}
	}

	select {
	case v.sem <- struct{}{}:
		defer func() { <-v.sem }()
	case <-ctx.Done():
		return Info{Domain: domain, TLD: tld, Status: StatusUnknown, Error: ctx.Err().Error()}
	}

	reqURL := baseURL + "domain/" + domain
	backoff := 600 * time.Millisecond

	for attempt := 0; attempt <= v.cfg.MaxRetries; attempt++ {
		if err := hl.acquire(ctx); err != nil {
			code := 0
			if err == errHostRateLimited {
				code = http.StatusTooManyRequests
			}
			return Info{Domain: domain, TLD: tld, Status: StatusUnknown, StatusCode: code, Error: err.Error()}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			hl.release()
			return Info{Domain: domain, TLD: tld, Status: StatusUnknown, Error: err.Error()}
		}
		req.Header.Set("Accept", "application/rdap+json, application/json")
		req.Header.Set("User-Agent", "domain-hunter/1.0")

		resp, err := v.client.Do(req)
		hl.release()
		if err != nil {
			if attempt < v.cfg.MaxRetries && ctx.Err() == nil {
				sleepCtx(ctx, backoff)
				backoff *= 2
				continue
			}
			return Info{Domain: domain, TLD: tld, Status: StatusUnknown, Error: err.Error()}
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()

		switch resp.StatusCode {
		case http.StatusNotFound:
			return Info{
				Domain:     domain,
				TLD:        tld,
				Status:     StatusAvailable,
				StatusCode: resp.StatusCode,
			}
		case http.StatusOK:
			info := ParseRDAPJSON(domain, body)
			info.TLD = tld
			info.StatusCode = resp.StatusCode
			return info
		case http.StatusTooManyRequests:
			// If registry sends a long Retry-After (e.g. Cloudflare 1015 ban), trip circuit breaker immediately
			// so peer goroutines fall back to DNS in milliseconds instead of hanging.
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if secs, err := strconv.Atoi(ra); err == nil && secs > 10 {
					hl.tripCircuit(time.Duration(secs) * time.Second)
					return Info{Domain: domain, TLD: tld, Status: StatusUnknown, StatusCode: http.StatusTooManyRequests, Error: "HTTP 429"}
				}
			}
			if attempt < v.cfg.MaxRetries {
				hl.throttle(backoff)
				sleepCtx(ctx, backoff)
				backoff *= 2
				continue
			}
			hl.tripCircuit(60 * time.Second)
			return Info{Domain: domain, TLD: tld, Status: StatusUnknown, StatusCode: http.StatusTooManyRequests, Error: "HTTP 429"}
		case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
			if attempt < v.cfg.MaxRetries {
				sleepCtx(ctx, backoff)
				backoff *= 2
				continue
			}
			return Info{
				Domain:     domain,
				TLD:        tld,
				Status:     StatusUnknown,
				StatusCode: resp.StatusCode,
				Error:      fmt.Sprintf("HTTP %d", resp.StatusCode),
			}
		default:
			return Info{
				Domain:     domain,
				TLD:        tld,
				Status:     StatusUnknown,
				StatusCode: resp.StatusCode,
				Error:      fmt.Sprintf("HTTP %d", resp.StatusCode),
			}
		}
	}

	return Info{Domain: domain, TLD: tld, Status: StatusUnknown, Error: "retries exhausted"}
}

// CheckWord checks a single label (e.g. "hello") concurrently across all 24 saved TLDs.
// Results preserve the order of AllowedTLDs.
func (v *Verifier) CheckWord(ctx context.Context, label string) ([]Info, error) {
	label = strings.ToLower(strings.TrimSpace(label))
	if !IsValidLabel(label) {
		return nil, fmt.Errorf("invalid domain name %q (use letters, digits, and hyphens; 1-63 chars)", label)
	}

	results := make([]Info, len(AllowedTLDs))
	var wg sync.WaitGroup
	wg.Add(len(AllowedTLDs))

	for i, tld := range AllowedTLDs {
		go func(idx int, ext string) {
			defer wg.Done()
			results[idx] = v.Check(ctx, label+"."+ext)
		}(i, tld)
	}

	wg.Wait()
	return results, nil
}

// IsValidLabel validates a single DNS label (RFC 1035/1123).
func IsValidLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// IsValidDomain validates a full domain with at least one dot (e.g. "hello.cool").
func IsValidDomain(d string) bool {
	d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
	if len(d) < 3 || len(d) > 253 {
		return false
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if !IsValidLabel(p) {
			return false
		}
	}
	tld := parts[len(parts)-1]
	return len(tld) >= 2
}

// ParseRDAPJSON extracts registration status and expiration dates from an RDAP 200 response.
func ParseRDAPJSON(domain string, body []byte) Info {
	info := Info{
		Domain: domain,
		Status: StatusTaken,
	}
	var doc struct {
		Status []string `json:"status"`
		Events []struct {
			EventAction string `json:"eventAction"`
			EventDate   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return info
	}
	info.EPPStatus = doc.Status
	for _, ev := range doc.Events {
		switch strings.ToLower(ev.EventAction) {
		case "expiration":
			info.ExpiresAt = ev.EventDate
		case "registration":
			info.CreatedAt = ev.EventDate
		}
	}
	return info
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}
