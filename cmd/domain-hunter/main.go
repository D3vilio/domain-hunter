package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/D3vilio/domain-hunter/internal/dnsfast"
	"github.com/D3vilio/domain-hunter/internal/generator"
	"github.com/D3vilio/domain-hunter/internal/rdap"
	"github.com/D3vilio/domain-hunter/internal/scanner"
	"github.com/D3vilio/domain-hunter/internal/telegram"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch os.Args[1] {
	case "scan":
		runScan(ctx, os.Args[2:])
	case "check":
		runCheck(ctx, os.Args[2:])
	case "bot":
		runBot(ctx, os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`domain-hunter — High-speed 2-stage domain scanner (UDP DNS -> RDAP) + Telegram bot

Usage:
  domain-hunter scan [flags]      Mass-scan domains (10,000+ in < 10s)
  domain-hunter check <d1> ...    Instant official RDAP check on specific domains
  domain-hunter bot [flags]       Run the Telegram bot (uses TELEGRAM_BOT_TOKEN)

Examples:
  domain-hunter scan --mode 5l --count 10000
  domain-hunter scan --mode 4c --count 10000 --clean
  domain-hunter scan --pattern cvcvc --count 10000 --out found.txt
  domain-hunter check k4vx.com kavel.com
  TELEGRAM_BOT_TOKEN=123:abc domain-hunter bot`)
}

func runScan(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	modeStr := fs.String("mode", "5l", "Generation mode: 5l (pronounceable 5-letter), 4c (4-char letters+digits), pattern")
	pattern := fs.String("pattern", "", "Custom pattern when --mode=pattern (e.g. cvcvc, llnl, go???, cvcv.dev)")
	tld := fs.String("tld", "com", "Target TLD (without leading dot)")
	count := fs.Int("count", 10000, "Number of unique domains to scan")
	clean := fs.Bool("clean", true, "Avoid visually ambiguous chars (0/o, 1/l/i) in 4c & stricter brandability in 5l")
	prefix := fs.String("prefix", "", "Optional required prefix")
	suffix := fs.String("suffix", "", "Optional required suffix")
	concurrency := fs.Int("concurrency", 1000, "Concurrent in-flight DNS queries")
	verifyLimit := fs.Int("verify", 40, "Max top-scored NXDOMAIN candidates to RDAP-verify (0 = verify all, -1 = DNS-only)")
	rdapRate := fs.Float64("rdap-rate", 25, "RDAP requests per second")
	topShow := fs.Int("top", 30, "Number of top available domains to print")
	outFile := fs.String("out", "", "Optional path to write available domains (.txt)")
	seed := fs.Uint64("seed", 0, "Optional deterministic RNG seed (0 = random)")
	_ = fs.Parse(args)

	mode := generator.Mode(strings.ToLower(*modeStr))
	targetTLD := generator.NormalizeTLD(*tld)
	if *pattern != "" {
		mode = generator.ModePattern
		if idx := strings.LastIndexByte(*pattern, '.'); idx > 0 && idx < len(*pattern)-1 {
			targetTLD = generator.NormalizeTLD((*pattern)[idx+1:])
		}
	}
	if !rdap.IsAllowedTLD(targetTLD) {
		log.Fatalf("TLD .%s is not in the allowed extensions list (%s)", targetTLD, rdap.AllowedTLDsFormatted())
	}

	domains, err := generator.Generate(generator.Options{
		Mode:    mode,
		Pattern: *pattern,
		TLD:     targetTLD,
		Count:   *count,
		Clean:   *clean,
		Prefix:  *prefix,
		Suffix:  *suffix,
		Seed:    *seed,
	})
	if err != nil {
		log.Fatalf("generate error: %v", err)
	}

	dnsCfg := dnsfast.DefaultConfig()
	dnsCfg.Concurrency = *concurrency
	rdapCfg := rdap.DefaultConfig()
	rdapCfg.RatePerSec = *rdapRate

	engine, err := scanner.NewEngine(ctx, dnsCfg, rdapCfg)
	if err != nil {
		log.Fatalf("scanner init error: %v", err)
	}
	defer engine.Close()

	fmt.Printf("Probed %d healthy DNS resolvers. Scanning %d domains (mode=%s, tld=.%s)...\n",
		len(engine.ActiveResolvers()), len(domains), mode, targetTLD)

	summary := engine.Scan(ctx, domains, scanner.Options{
		VerifyLimit: *verifyLimit,
		OnProgress: func(p scanner.Progress) {
			switch p.Stage {
			case "dns":
				fmt.Printf("\r[DNS]  %d/%d (%.0f qps) | NXDOMAIN: %d | Taken: %d | %.1fs   ",
					p.DNSScanned, p.Total, p.DNSQPS, p.DNSNXDomain, p.DNSTaken, p.Elapsed.Seconds())
			case "rdap":
				fmt.Printf("\r[RDAP] Verified %d/%d | Confirmed Available: %d | %.1fs           ",
					p.RDAPChecked, p.RDAPTarget, p.VerifiedAvail, p.Elapsed.Seconds())
			case "done":
				fmt.Print("\r                                                                            \r")
			}
		},
	})

	fmt.Printf("Done in %.2fs (DNS: %.2fs @ %.0f domains/sec | RDAP: %.2fs)\n",
		summary.TotalElapsed.Seconds(), summary.DNSElapsed.Seconds(), summary.DNSQPS, summary.RDAPElapsed.Seconds())
	fmt.Printf("Stats: Total=%d | Taken=%d | ServFail=%d | Err=%d | DNS-NXDOMAIN=%d | RDAP-Verified-Avail=%d (false-pos=%d, unknown=%d)\n\n",
		summary.Total, summary.DNSTaken, summary.DNSServFail, summary.DNSError,
		summary.DNSNXDomain, len(summary.VerifiedAvailable), summary.RDAPFalsePositive, summary.RDAPUnknown)

	list := summary.VerifiedAvailable
	header := "Top RDAP-Verified Available Domains:"
	if *verifyLimit < 0 {
		list = summary.AllDNSCandidates
		header = "Top DNS-NXDOMAIN Candidates (unverified):"
	}

	if len(list) == 0 {
		fmt.Println("No available domains found in this batch.")
	} else {
		fmt.Println(header)
		limit := len(list)
		if *topShow > 0 && *topShow < limit {
			limit = *topShow
		}
		for i := 0; i < limit; i++ {
			c := list[i]
			fmt.Printf("  %2d. %-16s  score=%d\n", i+1, c.Domain, c.Score)
		}
	}

	if *outFile != "" {
		if err := writeResultsFile(*outFile, summary); err != nil {
			log.Fatalf("write output error: %v", err)
		}
		fmt.Printf("\nSaved results to %s\n", *outFile)
	}
}

func writeResultsFile(path string, s scanner.Summary) error {
	var sb strings.Builder
	sb.WriteString("# RDAP-VERIFIED AVAILABLE DOMAINS\n")
	for _, c := range s.VerifiedAvailable {
		sb.WriteString(fmt.Sprintf("%s\tscore=%d\tverified\n", c.Domain, c.Score))
	}
	if len(s.AllDNSCandidates) > len(s.VerifiedAvailable) {
		sb.WriteString("\n# ADDITIONAL DNS-NXDOMAIN CANDIDATES\n")
		seen := make(map[string]struct{}, len(s.VerifiedAvailable))
		for _, c := range s.VerifiedAvailable {
			seen[c.Domain] = struct{}{}
		}
		for _, c := range s.AllDNSCandidates {
			if _, ok := seen[c.Domain]; ok {
				continue
			}
			sb.WriteString(fmt.Sprintf("%s\tscore=%d\tdns_nxdomain\n", c.Domain, c.Score))
		}
	}
	return os.WriteFile(path, []byte(sb.String()), 0644)
}

func runCheck(ctx context.Context, args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: domain-hunter check <word|domain> [...]")
		os.Exit(1)
	}
	eng, err := scanner.NewEngine(ctx, dnsfast.DefaultConfig(), rdap.DefaultConfig())
	if err != nil {
		log.Fatalf("engine init error: %v", err)
	}
	defer eng.Close()

	for _, raw := range args {
		item := strings.ToLower(strings.TrimSpace(raw))
		if !strings.Contains(item, ".") {
			start := time.Now()
			results, err := eng.CheckWord(ctx, item)
			if err != nil {
				fmt.Printf("ERROR %s: %v\n", item, err)
				continue
			}
			var avail, taken, unk []string
			for _, r := range results {
				label := r.Domain
				if r.Note != "" {
					label += " (" + r.Note + ")"
				}
				switch r.Status {
				case rdap.StatusAvailable:
					avail = append(avail, label)
				case rdap.StatusTaken:
					taken = append(taken, label)
				default:
					unk = append(unk, fmt.Sprintf("%s (%s)", r.Domain, r.Error))
				}
			}
			fmt.Printf("Checked %q across %d extensions in %.2fs\n", item, len(results), time.Since(start).Seconds())
			fmt.Printf("Available (%d): %s\n", len(avail), strings.Join(avail, ", "))
			fmt.Printf("Taken (%d):     %s\n", len(taken), strings.Join(taken, ", "))
			if len(unk) > 0 {
				fmt.Printf("Unknown (%d):   %s\n", len(unk), strings.Join(unk, ", "))
			}
			continue
		}

		start := time.Now()
		info := eng.CheckRDAPAny(ctx, item)
		ms := time.Since(start).Milliseconds()
		note := ""
		if info.Note != "" {
			note = " [" + info.Note + "]"
		}
		switch info.Status {
		case rdap.StatusAvailable:
			fmt.Printf("AVAILABLE  %-20s (%dms)%s\n", item, ms, note)
		case rdap.StatusTaken:
			fmt.Printf("TAKEN      %-20s (%dms)%s exp=%s status=%v\n", item, ms, note, info.ExpiresAt, info.EPPStatus)
		default:
			fmt.Printf("UNKNOWN    %-20s (%dms) err=%s\n", item, ms, info.Error)
		}
	}
}

func runBot(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("bot", flag.ExitOnError)
	token := fs.String("token", os.Getenv("TELEGRAM_BOT_TOKEN"), "Telegram Bot Token (or set TELEGRAM_BOT_TOKEN env var)")
	allowedStr := fs.String("allowed-chats", os.Getenv("ALLOWED_CHAT_IDS"), "Optional comma-separated allowed chat IDs")
	concurrency := fs.Int("concurrency", 700, "Concurrent in-flight DNS queries")
	verifyLimit := fs.Int("verify", 50, "Top NXDOMAIN candidates to RDAP-verify per scan")
	maxCount := fs.Int("max-count", 50000, "Max domains per sampled Telegram scan command")
	_ = fs.Parse(args)

	if strings.TrimSpace(*token) == "" {
		log.Fatal("missing Telegram bot token: pass --token or set TELEGRAM_BOT_TOKEN")
	}

	allowed := make(map[int64]bool)
	if strings.TrimSpace(*allowedStr) != "" {
		for _, part := range strings.Split(*allowedStr, ",") {
			if id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
				allowed[id] = true
			}
		}
	}

	dnsCfg := dnsfast.DefaultConfig()
	dnsCfg.Concurrency = *concurrency
	rdapCfg := rdap.DefaultConfig()

	engine, err := scanner.NewEngine(ctx, dnsCfg, rdapCfg)
	if err != nil {
		log.Fatalf("scanner init error: %v", err)
	}
	defer engine.Close()

	bot := telegram.NewBot(telegram.BotConfig{
		Token:          *token,
		AllowedChatIDs: allowed,
		DefaultVerify:  *verifyLimit,
		MaxScanCount:   *maxCount,
	}, engine)

	// If hosted on a PaaS web dyno (Heroku/Render/Railway/Fly.io) that injects PORT,
	// serve a minimal health endpoint so platform boot healthchecks succeed.
	if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
		mux := http.NewServeMux()
		healthHandler := func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","service":"domain-hunter"}`))
		}
		mux.HandleFunc("/", healthHandler)
		mux.HandleFunc("/healthz", healthHandler)
		srv := &http.Server{
			Addr:              ":" + port,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			log.Printf("Health server listening on :%s", port)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("Health server error: %v", err)
			}
		}()
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		}()
	}

	if err := bot.Run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("bot exited with error: %v", err)
	}
}
