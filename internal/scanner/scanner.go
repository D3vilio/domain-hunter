package scanner

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/D3vilio/domain-hunter/internal/dnsfast"
	"github.com/D3vilio/domain-hunter/internal/generator"
	"github.com/D3vilio/domain-hunter/internal/rdap"
)

// Candidate represents a verified (or DNS-screened) available domain with its brand score.
type Candidate struct {
	Domain       string
	Score        int
	RDAPVerified bool
	RDAPStatus   rdap.Status
	EPPStatus    []string
	ExpiresAt    string
}

// Progress reports live scan metrics.
type Progress struct {
	Stage           string // "dns" or "rdap" or "done"
	Total           int
	DNSScanned      int
	DNSNXDomain     int
	DNSTaken        int
	DNSServFail     int
	DNSError        int
	RDAPTarget      int
	RDAPChecked     int
	VerifiedAvail   int
	Elapsed         time.Duration
	DNSQPS          float64
	ActiveResolvers int
}

// Options configures a 2-stage scan.
type Options struct {
	DNSConfig   dnsfast.Config
	RDAPConfig  rdap.Config
	VerifyLimit int  // Max top-scored NXDOMAIN candidates to RDAP-verify (0 = verify all, -1 = skip RDAP / DNS-only)
	AllowAnyTLD bool // If true, use IANA RDAP bootstrap for any TLD instead of strict 24-TLD allowlist
	OnProgress  func(Progress)
}

// Summary is the complete result of a 2-stage scan.
type Summary struct {
	Total             int
	DNSElapsed        time.Duration
	RDAPElapsed       time.Duration
	TotalElapsed      time.Duration
	DNSQPS            float64
	ActiveResolvers   int
	DNSTaken          int
	DNSNXDomain       int
	DNSServFail       int
	DNSError          int
	RDAPChecked       int
	RDAPFalsePositive int // NXDOMAIN in DNS, but TAKEN in RDAP (e.g. clientHold / no nameservers)
	RDAPUnknown       int // Rate-limited or errored RDAP checks
	VerifiedAvailable []Candidate
	AllDNSCandidates  []Candidate // Sorted by score descending
}

// Engine reuses an active DNS scanner and RDAP verifier across scans (ideal for Telegram bot).
type Engine struct {
	dns  *dnsfast.Scanner
	rdap *rdap.Verifier
}

// NewEngine initializes the DNS resolver pool and RDAP HTTP client once.
func NewEngine(ctx context.Context, dnsCfg dnsfast.Config, rdapCfg rdap.Config) (*Engine, error) {
	ds, err := dnsfast.New(ctx, dnsCfg)
	if err != nil {
		return nil, err
	}
	rv := rdap.New(rdapCfg)
	return &Engine{dns: ds, rdap: rv}, nil
}

// Close releases underlying UDP sockets.
func (e *Engine) Close() {
	if e.dns != nil {
		e.dns.Close()
	}
}

// ActiveResolvers returns the healthy DNS resolvers currently active.
func (e *Engine) ActiveResolvers() []string {
	return e.dns.ActiveResolvers()
}

// CheckRDAP performs an authoritative RDAP lookup (strictly 24 saved TLDs),
// automatically falling back to UDP DNS NS if the registry RDAP server is temporarily 429-throttled.
func (e *Engine) CheckRDAP(ctx context.Context, domain string) rdap.Info {
	info := e.rdap.Check(ctx, domain)
	return e.fallbackDNSIfThrottled(ctx, domain, info)
}

// CheckRDAPAny checks ANY TLD via official IANA RDAP bootstrap, falling back to DNS NS
// if the TLD has no public RDAP server or is temporarily 429-throttled.
func (e *Engine) CheckRDAPAny(ctx context.Context, domain string) rdap.Info {
	info := e.rdap.CheckAny(ctx, domain)
	return e.fallbackDNSIfThrottled(ctx, domain, info)
}

func (e *Engine) fallbackDNSIfThrottled(ctx context.Context, domain string, info rdap.Info) rdap.Info {
	if info.Status != rdap.StatusUnknown || e.dns == nil {
		return info
	}
	shouldFallback := info.StatusCode == 429 ||
		strings.Contains(info.Error, "429") ||
		strings.Contains(info.Error, "rate-limited") ||
		strings.Contains(info.Error, "no public RDAP server")
	if !shouldFallback {
		return info
	}
	dnsRes := e.dns.CheckOne(ctx, domain)
	switch dnsRes.Status {
	case dnsfast.StatusNXDomain:
		info.Status = rdap.StatusAvailable
		info.Note = "DNS"
		info.Error = ""
	case dnsfast.StatusTaken, dnsfast.StatusServFail:
		info.Status = rdap.StatusTaken
		info.Note = "DNS"
		info.Error = ""
	}
	return info
}

// CheckWord checks a single name across all 24 saved TLDs in parallel (with automatic DNS fallback on RDAP 429).
func (e *Engine) CheckWord(ctx context.Context, label string) ([]rdap.Info, error) {
	label = strings.ToLower(strings.TrimSpace(label))
	if !rdap.IsValidLabel(label) {
		return nil, fmt.Errorf("invalid domain name %q", label)
	}
	domains := make([]string, len(rdap.AllowedTLDs))
	for i, tld := range rdap.AllowedTLDs {
		domains[i] = label + "." + tld
	}
	return e.CheckDomainsParallel(ctx, domains, true), nil
}

// CheckWordWithTLDs checks a single name across an arbitrary custom TLD list in parallel
// using IANA RDAP bootstrap with automatic DNS fallback.
func (e *Engine) CheckWordWithTLDs(ctx context.Context, label string, tlds []string) ([]rdap.Info, error) {
	label = strings.ToLower(strings.TrimSpace(label))
	if !rdap.IsValidLabel(label) {
		return nil, fmt.Errorf("invalid domain name %q", label)
	}
	if len(tlds) == 0 {
		return nil, fmt.Errorf("at least one TLD is required")
	}
	domains := make([]string, len(tlds))
	for i, tld := range tlds {
		domains[i] = label + "." + strings.TrimPrefix(strings.ToLower(strings.TrimSpace(tld)), ".")
	}
	return e.CheckDomainsParallel(ctx, domains, false), nil
}

// CheckDomainsParallel checks a list of full domains concurrently via RDAP (strict24 or any-TLD).
func (e *Engine) CheckDomainsParallel(ctx context.Context, domains []string, strict24 bool) []rdap.Info {
	out := make([]rdap.Info, len(domains))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 24)
	for i, d := range domains {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, dom string) {
			defer wg.Done()
			defer func() { <-sem }()
			if strict24 {
				out[idx] = e.CheckRDAP(ctx, dom)
			} else {
				out[idx] = e.CheckRDAPAny(ctx, dom)
			}
		}(i, d)
	}
	wg.Wait()
	return out
}

// Scan runs Stage 1 (fast UDP DNS) across all domains, ranks NXDOMAIN hits by brandability,
// and runs Stage 2 (authoritative RDAP) on the top candidates.
func (e *Engine) Scan(ctx context.Context, domains []string, opts Options) Summary {
	start := time.Now()
	total := len(domains)
	resolversCount := len(e.dns.ActiveResolvers())

	var (
		dnsScanned  atomic.Int64
		dnsNX       atomic.Int64
		dnsTaken    atomic.Int64
		dnsServFail atomic.Int64
		dnsErr      atomic.Int64

		candMu     sync.Mutex
		candidates []Candidate
	)

	// Periodic progress reporter during Stage 1.
	stopProg := make(chan struct{})
	var progWG sync.WaitGroup
	if opts.OnProgress != nil {
		progWG.Add(1)
		go func() {
			defer progWG.Done()
			ticker := time.NewTicker(400 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					elapsed := time.Since(start)
					scanned := int(dnsScanned.Load())
					qps := 0.0
					if elapsed.Seconds() > 0 {
						qps = float64(scanned) / elapsed.Seconds()
					}
					opts.OnProgress(Progress{
						Stage:           "dns",
						Total:           total,
						DNSScanned:      scanned,
						DNSNXDomain:     int(dnsNX.Load()),
						DNSTaken:        int(dnsTaken.Load()),
						DNSServFail:     int(dnsServFail.Load()),
						DNSError:        int(dnsErr.Load()),
						Elapsed:         elapsed,
						DNSQPS:          qps,
						ActiveResolvers: resolversCount,
					})
				case <-stopProg:
					return
				}
			}
		}()
	}

	// Stage 1: High-speed UDP DNS NS scan.
	e.dns.ScanStream(ctx, domains, func(res dnsfast.Result) {
		dnsScanned.Add(1)
		switch res.Status {
		case dnsfast.StatusNXDomain:
			dnsNX.Add(1)
			c := Candidate{
				Domain: res.Domain,
				Score:  generator.ScoreDomain(res.Domain),
			}
			candMu.Lock()
			candidates = append(candidates, c)
			candMu.Unlock()
		case dnsfast.StatusTaken:
			dnsTaken.Add(1)
		case dnsfast.StatusServFail:
			dnsServFail.Add(1)
		default:
			dnsErr.Add(1)
		}
	})

	close(stopProg)
	progWG.Wait()

	dnsElapsed := time.Since(start)
	dnsQPS := 0.0
	if dnsElapsed.Seconds() > 0 {
		dnsQPS = float64(dnsScanned.Load()) / dnsElapsed.Seconds()
	}

	// Sort all DNS candidates by brandability score (descending), then alphabetically.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].Domain < candidates[j].Domain
	})

	summary := Summary{
		Total:            total,
		DNSElapsed:       dnsElapsed,
		DNSQPS:           dnsQPS,
		ActiveResolvers:  resolversCount,
		DNSTaken:         int(dnsTaken.Load()),
		DNSNXDomain:      int(dnsNX.Load()),
		DNSServFail:      int(dnsServFail.Load()),
		DNSError:         int(dnsErr.Load()),
		AllDNSCandidates: candidates,
	}

	// Stage 2: Authoritative RDAP verification on the top candidates.
	if opts.VerifyLimit < 0 || len(candidates) == 0 || ctx.Err() != nil {
		summary.TotalElapsed = time.Since(start)
		if opts.OnProgress != nil {
			opts.OnProgress(Progress{
				Stage:           "done",
				Total:           total,
				DNSScanned:      int(dnsScanned.Load()),
				DNSNXDomain:     summary.DNSNXDomain,
				DNSTaken:        summary.DNSTaken,
				DNSServFail:     summary.DNSServFail,
				DNSError:        summary.DNSError,
				Elapsed:         summary.TotalElapsed,
				DNSQPS:          dnsQPS,
				ActiveResolvers: resolversCount,
			})
		}
		return summary
	}

	toVerify := len(candidates)
	if opts.VerifyLimit > 0 && opts.VerifyLimit < toVerify {
		toVerify = opts.VerifyLimit
	}
	verifyBatch := selectDiverseCandidatesWithFilter(candidates, toVerify, func(domain string) bool {
		if dot := strings.LastIndexByte(domain, '.'); dot >= 0 && dot < len(domain)-1 {
			return !e.rdap.IsHostThrottled(domain[dot+1:])
		}
		return true
	})

	rdapStart := time.Now()
	var (
		rdapChecked  atomic.Int64
		availCount   atomic.Int64
		falsePos     atomic.Int64
		unknownCount atomic.Int64
		verifiedMu   sync.Mutex
		verifiedList []Candidate
	)

	stopRDAPProg := make(chan struct{})
	var rdapProgWG sync.WaitGroup
	if opts.OnProgress != nil {
		rdapProgWG.Add(1)
		go func() {
			defer rdapProgWG.Done()
			ticker := time.NewTicker(400 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					opts.OnProgress(Progress{
						Stage:           "rdap",
						Total:           total,
						DNSScanned:      int(dnsScanned.Load()),
						DNSNXDomain:     summary.DNSNXDomain,
						DNSTaken:        summary.DNSTaken,
						DNSServFail:     summary.DNSServFail,
						DNSError:        summary.DNSError,
						RDAPTarget:      len(verifyBatch),
						RDAPChecked:     int(rdapChecked.Load()),
						VerifiedAvail:   int(availCount.Load()),
						Elapsed:         time.Since(start),
						DNSQPS:          dnsQPS,
						ActiveResolvers: resolversCount,
					})
				case <-stopRDAPProg:
					return
				}
			}
		}()
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 24)
	for _, cand := range verifyBatch {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(c Candidate) {
			defer wg.Done()
			defer func() { <-sem }()
			var info rdap.Info
			if opts.AllowAnyTLD {
				info = e.rdap.CheckAny(ctx, c.Domain)
			} else {
				info = e.rdap.Check(ctx, c.Domain)
			}
			rdapChecked.Add(1)
			c.RDAPVerified = true
			c.RDAPStatus = info.Status
			c.EPPStatus = info.EPPStatus
			c.ExpiresAt = info.ExpiresAt
			switch info.Status {
			case rdap.StatusAvailable:
				availCount.Add(1)
				verifiedMu.Lock()
				verifiedList = append(verifiedList, c)
				verifiedMu.Unlock()
			case rdap.StatusTaken:
				falsePos.Add(1)
			default:
				unknownCount.Add(1)
			}
		}(cand)
	}
	wg.Wait()
	close(stopRDAPProg)
	rdapProgWG.Wait()

	sort.Slice(verifiedList, func(i, j int) bool {
		if verifiedList[i].Score != verifiedList[j].Score {
			return verifiedList[i].Score > verifiedList[j].Score
		}
		return verifiedList[i].Domain < verifiedList[j].Domain
	})

	summary.RDAPElapsed = time.Since(rdapStart)
	summary.TotalElapsed = time.Since(start)
	summary.RDAPChecked = int(rdapChecked.Load())
	summary.RDAPFalsePositive = int(falsePos.Load())
	summary.RDAPUnknown = int(unknownCount.Load())
	summary.VerifiedAvailable = verifiedList

	if opts.OnProgress != nil {
		opts.OnProgress(Progress{
			Stage:           "done",
			Total:           total,
			DNSScanned:      int(dnsScanned.Load()),
			DNSNXDomain:     summary.DNSNXDomain,
			DNSTaken:        summary.DNSTaken,
			DNSServFail:     summary.DNSServFail,
			DNSError:        summary.DNSError,
			RDAPTarget:      len(verifyBatch),
			RDAPChecked:     summary.RDAPChecked,
			VerifiedAvail:   len(verifiedList),
			Elapsed:         summary.TotalElapsed,
			DNSQPS:          dnsQPS,
			ActiveResolvers: resolversCount,
		})
	}

	return summary
}

// selectDiverseCandidatesWithFilter prioritizes candidates whose predicate returns true
// (e.g. non-throttled RDAP registries) while preserving diversity across hosts.
func selectDiverseCandidatesWithFilter(sorted []Candidate, limit int, prefer func(domain string) bool) []Candidate {
	if prefer == nil {
		return selectDiverseCandidates(sorted, limit)
	}
	preferred := make([]Candidate, 0, len(sorted))
	for _, c := range sorted {
		if prefer(c.Domain) {
			preferred = append(preferred, c)
		}
	}
	if len(preferred) >= limit {
		return selectDiverseCandidates(preferred, limit)
	}
	return selectDiverseCandidates(sorted, limit)
}

// selectDiverseCandidates picks up to limit highest-scoring candidates while round-robining
// across distinct TLDs (and registry hosts) so Stage 2 doesn't hammer one registry back-to-back.
func selectDiverseCandidates(sorted []Candidate, limit int) []Candidate {
	if limit <= 0 || limit >= len(sorted) {
		return sorted
	}

	// Group by registry host first, then round-robin across hosts (and TLDs within each host).
	type bucket struct {
		host  string
		items []Candidate
	}
	hostIdx := make(map[string]int)
	var buckets []bucket

	// Look within a generous top slice so we keep high-scoring domains while getting full TLD diversity.
	poolSize := limit * 40
	if poolSize > len(sorted) {
		poolSize = len(sorted)
	}
	for _, c := range sorted[:poolSize] {
		tld := ""
		if dot := strings.LastIndexByte(c.Domain, '.'); dot >= 0 && dot < len(c.Domain)-1 {
			tld = c.Domain[dot+1:]
		}
		host := rdap.RegistryHostForTLD(tld)
		idx, ok := hostIdx[host]
		if !ok {
			idx = len(buckets)
			hostIdx[host] = idx
			buckets = append(buckets, bucket{host: host})
		}
		buckets[idx].items = append(buckets[idx].items, c)
	}

	if len(buckets) <= 1 {
		return sorted[:limit]
	}

	out := make([]Candidate, 0, limit)
	cursors := make([]int, len(buckets))
	for len(out) < limit {
		progressed := false
		for i := range buckets {
			if cursors[i] < len(buckets[i].items) {
				out = append(out, buckets[i].items[cursors[i]])
				cursors[i]++
				progressed = true
				if len(out) >= limit {
					break
				}
			}
		}
		if !progressed {
			break
		}
	}
	return out
}
