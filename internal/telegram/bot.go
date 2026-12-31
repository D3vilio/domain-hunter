package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/D3vilio/domain-hunter/internal/generator"
	"github.com/D3vilio/domain-hunter/internal/rdap"
	"github.com/D3vilio/domain-hunter/internal/scanner"
)

const (
	txtResponseThreshold = 20      // Send results as a .txt file when results exceed 20
	maxUploadBytes       = 2 << 20 // 2 MB max .txt upload size
	maxUploadEntries     = 15000   // Max parsed entries from an uploaded .txt
	directRDAPBatchLimit = 75      // <= 75 domains: direct parallel RDAP; > 75: 2-stage DNS -> RDAP
	maxExhaustiveScan    = 35000   // Covers /scan 1 (864), /scan 2 (31,104), /scan 1-2 (31,968)
	maxTelegramChars     = 3850    // Safely below Telegram's 4096-character limit
	maxCustomTLDs        = 50      // Max custom TLDs per chat
)

type chatMode uint8

const (
	modeNone chatMode = iota
	modeCheck24
	modeCheckAll
	modeCustom
)

func (m chatMode) label() string {
	switch m {
	case modeCheck24:
		return "24-TLD Mode"
	case modeCheckAll:
		return "Any-TLD Mode"
	case modeCustom:
		return "Custom Mode"
	default:
		return "Idle"
	}
}

// BotConfig configures the Telegram bot.
type BotConfig struct {
	Token          string
	AllowedChatIDs map[int64]bool // Empty = allow all chats
	DefaultVerify  int            // Default top NXDOMAIN candidates to RDAP-verify per scan
	MaxScanCount   int            // Safety cap for sampled scans (default 50000)
}

// Bot handles Telegram updates via long polling using pure Go stdlib.
type Bot struct {
	cfg         BotConfig
	engine      *scanner.Engine
	client      *http.Client
	baseURL     string
	fileBaseURL string

	mu         sync.Mutex
	active     map[int64]context.CancelFunc // Active long-running scan per chat
	modes      map[int64]chatMode           // Active interactive mode per chat
	customTLDs map[int64][]string           // Saved custom TLD list per chat
}

// NewBot constructs a Telegram bot backed by the fast scanning engine.
func NewBot(cfg BotConfig, engine *scanner.Engine) *Bot {
	if cfg.DefaultVerify <= 0 {
		cfg.DefaultVerify = 50
	}
	if cfg.MaxScanCount <= 0 {
		cfg.MaxScanCount = 50000
	}
	return &Bot{
		cfg:         cfg,
		engine:      engine,
		client:      &http.Client{Timeout: 45 * time.Second},
		baseURL:     "https://api.telegram.org/bot" + cfg.Token,
		fileBaseURL: "https://api.telegram.org/file/bot" + cfg.Token,
		active:      make(map[int64]context.CancelFunc),
		modes:       make(map[int64]chatMode),
		customTLDs:  make(map[int64][]string),
	}
}

type tgUpdate struct {
	UpdateID int64      `json:"update_id"`
	Message  *tgMessage `json:"message"`
}

type tgMessage struct {
	MessageID int64       `json:"message_id"`
	Chat      tgChat      `json:"chat"`
	Text      string      `json:"text"`
	Caption   string      `json:"caption"`
	Document  *tgDocument `json:"document"`
}

type tgDocument struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name"`
	MimeType string `json:"mime_type"`
	FileSize int64  `json:"file_size"`
}

type tgChat struct {
	ID int64 `json:"id"`
}

// Run registers commands, verifies identity, and starts long-polling Telegram until ctx is cancelled.
func (b *Bot) Run(ctx context.Context) error {
	username, err := b.getMe(ctx)
	if err != nil {
		return fmt.Errorf("telegram auth check failed: %w", err)
	}
	if err := b.setMyCommands(ctx); err != nil {
		log.Printf("setMyCommands warning: %v", err)
	}

	log.Printf("Telegram bot @%s started (%d active DNS resolvers, %d saved TLDs, owners=%d)",
		username, len(b.engine.ActiveResolvers()), len(rdap.AllowedTLDs), len(b.cfg.AllowedChatIDs))

	var offset int64
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		updates, err := b.getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Printf("getUpdates error: %v (retrying in 2s)", err)
			time.Sleep(2 * time.Second)
			continue
		}
		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if upd.Message == nil {
				continue
			}
			if strings.TrimSpace(upd.Message.Text) == "" && upd.Message.Document == nil {
				continue
			}
			go b.handleMessage(ctx, upd.Message)
		}
	}
}

func (b *Bot) getMode(chatID int64) chatMode {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.modes[chatID]
}

func (b *Bot) setMode(chatID int64, m chatMode) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if m == modeNone {
		delete(b.modes, chatID)
	} else {
		b.modes[chatID] = m
	}
}

func (b *Bot) getCustomTLDs(chatID int64) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	src := b.customTLDs[chatID]
	if len(src) == 0 {
		return nil
	}
	cp := make([]string, len(src))
	copy(cp, src)
	return cp
}

func (b *Bot) setCustomTLDs(chatID int64, tlds []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(tlds) == 0 {
		delete(b.customTLDs, chatID)
		return
	}
	cp := make([]string, len(tlds))
	copy(cp, tlds)
	b.customTLDs[chatID] = cp
}

func (b *Bot) handleMessage(rootCtx context.Context, msg *tgMessage) {
	chatID := msg.Chat.ID
	if len(b.cfg.AllowedChatIDs) > 0 && !b.cfg.AllowedChatIDs[chatID] {
		log.Printf("Ignoring unauthorized chat %d", chatID)
		return
	}

	if msg.Document != nil {
		b.handleDocument(rootCtx, chatID, msg.Document, msg.Caption)
		return
	}

	text := strings.TrimSpace(msg.Text)
	if strings.HasPrefix(text, "/ ") {
		text = "/" + strings.TrimSpace(text[2:])
	}
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return
	}

	// Non-command message: route by active mode.
	if !strings.HasPrefix(fields[0], "/") {
		switch b.getMode(chatID) {
		case modeCheck24:
			b.handleCheck24Items(rootCtx, chatID, fields)
		case modeCheckAll:
			b.handleCheckAllItems(rootCtx, chatID, fields)
		case modeCustom:
			b.handleCustomItems(rootCtx, chatID, fields)
		default:
			_, _ = b.sendMessage(rootCtx, chatID,
				"ℹ️ <b>No mode active</b>\n\n"+
					"• /check24 — Check words across 24 TLDs\n"+
					"• /custom — Check words across your own TLDs\n"+
					"• /checkall — Check full domains (e.g. <code>hello.cool</code>)\n"+
					"• /scan — Mass scan (<code>/scan 1</code>, <code>/scan 2</code>, <code>/scan 4-5</code>)\n"+
					"• Or upload a <code>.txt</code> file directly.")
		}
		return
	}

	cmd := strings.ToLower(fields[0])
	if at := strings.IndexByte(cmd, '@'); at > 0 {
		cmd = cmd[:at]
	}
	args := fields[1:]

	switch cmd {
	case "/start", "/help":
		_, _ = b.sendMessage(rootCtx, chatID, helpText(b.getMode(chatID)))

	case "/check24":
		b.setMode(chatID, modeCheck24)
		if len(args) > 0 {
			b.handleCheck24Items(rootCtx, chatID, args)
		} else {
			_, _ = b.sendMessage(rootCtx, chatID,
				"🟢 <b>24-TLD Mode Active</b>\n\n"+
					"Send any word (like <code>hello</code>) or a <code>.txt</code> file.\n"+
					"Send /back to exit.")
		}

	case "/checkall":
		b.setMode(chatID, modeCheckAll)
		if len(args) > 0 {
			b.handleCheckAllItems(rootCtx, chatID, args)
		} else {
			_, _ = b.sendMessage(rootCtx, chatID,
				"🟢 <b>Any-TLD Mode Active</b>\n\n"+
					"Send full domains (like <code>hello.cool</code>, <code>nova.ai</code>) or a <code>.txt</code> file.\n"+
					"Send /back to exit.")
		}

	case "/custom":
		b.handleCustomCommand(rootCtx, chatID, args)

	case "/back":
		prev := b.getMode(chatID)
		b.setMode(chatID, modeNone)
		stopped := b.cancelActive(chatID)
		switch {
		case prev != modeNone && stopped:
			_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf("↩️ Exited <b>%s</b> &amp; stopped scan.", html.EscapeString(prev.label())))
		case prev != modeNone:
			_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf("↩️ Exited <b>%s</b>.\nUse /check24, /custom, /checkall, or /scan.", html.EscapeString(prev.label())))
		case stopped:
			_, _ = b.sendMessage(rootCtx, chatID, "⏹ Scan stopped.")
		default:
			_, _ = b.sendMessage(rootCtx, chatID, "↩️ Back at main menu. Tap /help for commands.")
		}

	case "/stop", "/cancel":
		if b.cancelActive(chatID) {
			_, _ = b.sendMessage(rootCtx, chatID, "⏹ Scan stopped.")
		} else {
			_, _ = b.sendMessage(rootCtx, chatID, "No active scan running.")
		}

	case "/tlds", "/extensions":
		_, _ = b.sendMessage(rootCtx, chatID, formatTLDsMessage())

	case "/check":
		if len(args) == 0 {
			_, _ = b.sendMessage(rootCtx, chatID, "Send <code>/check hello</code> or switch to /check24, /custom, or /checkall.")
			return
		}
		switch b.getMode(chatID) {
		case modeCheckAll:
			b.handleCheckAllItems(rootCtx, chatID, args)
		case modeCustom:
			b.handleCustomItems(rootCtx, chatID, args)
		default:
			b.handleCheck24Items(rootCtx, chatID, args)
		}

	case "/scan":
		b.handleScanLength(rootCtx, chatID, args)

	case "/scan5":
		b.handleScanMode(rootCtx, chatID, generator.Mode5L, "", args)

	case "/scan4":
		b.handleScanMode(rootCtx, chatID, generator.Mode4C, "", args)

	case "/pattern":
		if len(args) == 0 {
			_, _ = b.sendMessage(rootCtx, chatID,
				"⚡ <b>Pattern Scan</b>\n\n"+
					"<code>/pattern cvcvc 10000</code>\n"+
					"<code>/pattern llnl 10000 .pro</code>\n"+
					"<code>/pattern cvcv.vip 5000</code>\n\n"+
					"Tokens: <code>c</code> consonant · <code>v</code> vowel · <code>l</code> letter · <code>n</code> digit")
			return
		}
		b.handleScanMode(rootCtx, chatID, generator.ModePattern, args[0], args[1:])

	default:
		_, _ = b.sendMessage(rootCtx, chatID, "Unknown command. Tap /help to see options.")
	}
}

func helpText(current chatMode) string {
	return strings.Join([]string{
		"🌐 <b>Domain Hunter</b>",
		fmt.Sprintf("Status: <b>%s</b>", html.EscapeString(current.label())),
		"",
		"🔍 <b>Check Modes</b>",
		"/check24 — Type words to check 24 TLDs",
		"/custom — Set your own TLDs (e.g. <code>/custom .com, .xyz</code>)",
		"/checkall — Type full domains (any TLD)",
		"/back — Exit mode or stop scan",
		"",
		"⚡ <b>Mass Scan (24 TLDs)</b>",
		"<code>/scan 1</code> — All 1-char combos (864)",
		"<code>/scan 2</code> — All 2-char combos (31,104)",
		"<code>/scan 4-5</code> — 4 &amp; 5 char domains",
		"<code>/scan5</code> · <code>/scan4</code> · <code>/pattern</code>",
		"",
		"📎 Upload a <code>.txt</code> file to bulk-check.",
		"📋 /tlds — 24 saved TLDs  ·  /stop — Cancel",
	}, "\n")
}

func formatTLDsMessage() string {
	var lines []string
	for i := 0; i < len(rdap.AllowedTLDs); i += 4 {
		end := i + 4
		if end > len(rdap.AllowedTLDs) {
			end = len(rdap.AllowedTLDs)
		}
		row := make([]string, 0, end-i)
		for _, t := range rdap.AllowedTLDs[i:end] {
			row = append(row, "<code>."+t+"</code>")
		}
		lines = append(lines, strings.Join(row, "  "))
	}
	return fmt.Sprintf("📋 <b>Saved Extensions (%d)</b>\n\n%s", len(rdap.AllowedTLDs), strings.Join(lines, "\n"))
}

// cleanTokens splits raw strings by commas/whitespace, strips BOM & URL prefixes, and deduplicates.
func cleanTokens(rawArgs []string, limit int) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, raw := range rawArgs {
		raw = strings.TrimPrefix(raw, "\xef\xbb\xbf") // Strip UTF-8 BOM if present
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
		}) {
			p := strings.ToLower(strings.TrimSpace(part))
			if p == "" || strings.HasPrefix(p, "#") {
				continue
			}
			p = strings.TrimPrefix(p, "https://")
			p = strings.TrimPrefix(p, "http://")
			p = strings.TrimPrefix(p, "www.")
			if slash := strings.IndexByte(p, '/'); slash >= 0 {
				p = p[:slash]
			}
			p = strings.Trim(p, ".")
			if p == "" {
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
			if limit > 0 && len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// handleCheck24Items checks bare words across all 24 saved TLDs, and explicit domains strictly within those 24 TLDs.
func (b *Bot) handleCheck24Items(ctx context.Context, chatID int64, rawArgs []string) {
	items := cleanTokens(rawArgs, maxUploadEntries)
	if len(items) == 0 {
		_, _ = b.sendMessage(ctx, chatID, "Send a valid word like <code>hello</code>.")
		return
	}

	var bareWords []string
	var exactDomains []string
	var rejected []string

	for _, it := range items {
		if strings.Contains(it, ".") {
			idx := strings.LastIndexByte(it, '.')
			tld := ""
			if idx > 0 && idx < len(it)-1 {
				tld = it[idx+1:]
			}
			if !rdap.IsAllowedTLD(tld) {
				rejected = append(rejected, it)
				continue
			}
			if rdap.IsValidDomain(it) {
				exactDomains = append(exactDomains, it)
			}
		} else if rdap.IsValidLabel(it) {
			bareWords = append(bareWords, it)
		}
	}

	if len(rejected) > 0 && len(bareWords) == 0 && len(exactDomains) == 0 {
		sample := rejected
		if len(sample) > 5 {
			sample = sample[:5]
		}
		_, _ = b.sendMessage(ctx, chatID, fmt.Sprintf(
			"🚫 Not in your 24 saved TLDs: <code>%s</code>\n\nSwitch to /checkall to check any extension, or tap /tlds.",
			html.EscapeString(strings.Join(sample, ", ")),
		))
		return
	}

	// Single bare word -> fast 24-TLD report without cancelling peer quick checks.
	if len(bareWords) == 1 && len(exactDomains) == 0 {
		word := bareWords[0]
		statusID, _ := b.sendMessage(ctx, chatID, fmt.Sprintf("🔍 Checking <code>%s</code> across 24 TLDs...", html.EscapeString(word)))
		start := time.Now()
		results, err := b.engine.CheckWord(ctx, word)
		elapsed := time.Since(start)
		if err != nil {
			_ = b.editOrSend(ctx, chatID, statusID, fmt.Sprintf("⚠️ Error: %s", html.EscapeString(err.Error())))
			return
		}
		report, availCount, txtBytes := formatSingleWordReport(word, "24 TLDs", results, elapsed)
		_ = b.editOrSend(ctx, chatID, statusID, report)
		if availCount > txtResponseThreshold {
			fname := makeCleanFilename("check24_"+word, time.Now())
			_ = b.sendDocument(ctx, chatID, fname, txtBytes, fmt.Sprintf("%s · %d available", word, availCount))
		}
		return
	}

	// Expand bare words across 24 TLDs + allowed explicit domains.
	domains := make([]string, 0, len(bareWords)*len(rdap.AllowedTLDs)+len(exactDomains))
	seenDom := make(map[string]struct{}, len(bareWords)*len(rdap.AllowedTLDs)+len(exactDomains))
	for _, w := range bareWords {
		for _, tld := range rdap.AllowedTLDs {
			d := w + "." + tld
			if _, ok := seenDom[d]; !ok {
				seenDom[d] = struct{}{}
				domains = append(domains, d)
			}
		}
	}
	for _, d := range exactDomains {
		if _, ok := seenDom[d]; !ok {
			seenDom[d] = struct{}{}
			domains = append(domains, d)
		}
	}

	if len(domains) == 0 {
		_, _ = b.sendMessage(ctx, chatID, "No valid domain names found.")
		return
	}

	label := fmt.Sprintf("check24 · %d words", len(bareWords))
	fileTag := "check24"
	if len(bareWords) == 0 {
		label = fmt.Sprintf("check24 · %d domains", len(exactDomains))
	}
	b.runBatchCheck(ctx, chatID, label, fileTag, domains, true, len(rejected))
}

// handleCheckAllItems checks explicit full domains (e.g. hello.cool, hello.com) across ANY TLD.
func (b *Bot) handleCheckAllItems(ctx context.Context, chatID int64, rawArgs []string) {
	items := cleanTokens(rawArgs, maxUploadEntries)
	if len(items) == 0 {
		_, _ = b.sendMessage(ctx, chatID, "Send full domains like <code>hello.cool</code> or <code>hello.com</code>.")
		return
	}

	var validDomains []string
	var bareWords []string
	for _, it := range items {
		if strings.Contains(it, ".") && rdap.IsValidDomain(it) {
			validDomains = append(validDomains, it)
		} else {
			bareWords = append(bareWords, it)
		}
	}

	if len(validDomains) == 0 {
		_, _ = b.sendMessage(ctx, chatID,
			"⚠️ Include the extension in <b>Any-TLD Mode</b> (e.g. <code>hello.cool</code>, <code>nova.ai</code>).\n\n"+
				"Use /check24 for bare words, or /back to exit.")
		return
	}

	b.runBatchCheck(ctx, chatID, fmt.Sprintf("checkall · %d domains", len(validDomains)), "checkall", validDomains, false, len(bareWords))
}

// parseCustomTLDs parses user-entered TLDs like ".com, .xyz, ai, .co" into clean lowercase TLD labels.
func parseCustomTLDs(rawArgs []string) (valid []string, invalid []string) {
	seen := make(map[string]struct{})
	for _, raw := range rawArgs {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
		}) {
			p := strings.ToLower(strings.TrimSpace(part))
			p = strings.TrimPrefix(p, ".")
			p = strings.TrimSuffix(p, ".")
			if p == "" {
				continue
			}
			// Reject multi-dot strings or invalid DNS labels (must be a clean TLD >= 2 chars).
			if strings.Contains(p, ".") || len(p) < 2 || !rdap.IsValidLabel(p) {
				invalid = append(invalid, part)
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			valid = append(valid, p)
			if len(valid) >= maxCustomTLDs {
				return valid, invalid
			}
		}
	}
	return valid, invalid
}

func formatCustomTLDsGrid(tlds []string) string {
	var lines []string
	for i := 0; i < len(tlds); i += 4 {
		end := i + 4
		if end > len(tlds) {
			end = len(tlds)
		}
		row := make([]string, 0, end-i)
		for _, t := range tlds[i:end] {
			row = append(row, "<code>."+html.EscapeString(t)+"</code>")
		}
		lines = append(lines, strings.Join(row, "  "))
	}
	return strings.Join(lines, "\n")
}

// handleCustomCommand manages /custom mode and custom TLD lists:
//   - /custom                   -> activate Custom Mode (shows saved list or asks for TLDs)
//   - /custom .com, .xyz, .ai   -> set custom TLDs & activate Custom Mode
//   - /custom add .io, .dev     -> append TLDs & activate Custom Mode
//   - /custom remove .xyz       -> remove TLDs from custom list
//   - /custom clear             -> clear saved custom TLDs
//   - /custom list              -> show saved custom TLDs
func (b *Bot) handleCustomCommand(ctx context.Context, chatID int64, args []string) {
	b.setMode(chatID, modeCustom)

	if len(args) == 0 || strings.EqualFold(args[0], "list") {
		saved := b.getCustomTLDs(chatID)
		if len(saved) == 0 {
			_, _ = b.sendMessage(ctx, chatID,
				"🟢 <b>Custom Mode Active</b>\n\n"+
					"No custom TLDs saved yet. Send your extensions now:\n"+
					"<code>.com, .xyz, .ai, .dev</code>\n\n"+
					"Send /back anytime to exit.")
			return
		}
		_, _ = b.sendMessage(ctx, chatID, fmt.Sprintf(
			"🟢 <b>Custom Mode Active (%d TLDs)</b>\n\n%s\n\n"+
				"Send any word (like <code>hello</code>) or a <code>.txt</code> file.\n"+
				"Manage: <code>/custom add .io</code> · <code>/custom remove .xyz</code> · <code>/custom clear</code> · /back",
			len(saved), formatCustomTLDsGrid(saved),
		))
		return
	}

	sub := strings.ToLower(args[0])
	switch sub {
	case "clear", "reset":
		b.setCustomTLDs(chatID, nil)
		_, _ = b.sendMessage(ctx, chatID,
			"🧹 Cleared your custom TLDs.\nSend new ones like <code>.com, .xyz, .ai</code> or /back to exit.")
		return

	case "add":
		added, invalid := parseCustomTLDs(args[1:])
		if len(added) == 0 {
			_, _ = b.sendMessage(ctx, chatID, "Usage: <code>/custom add .io, .ai, .dev</code>")
			return
		}
		merged := b.getCustomTLDs(chatID)
		seen := make(map[string]struct{}, len(merged))
		for _, t := range merged {
			seen[t] = struct{}{}
		}
		for _, t := range added {
			if _, ok := seen[t]; !ok && len(merged) < maxCustomTLDs {
				seen[t] = struct{}{}
				merged = append(merged, t)
			}
		}
		b.setCustomTLDs(chatID, merged)
		msg := fmt.Sprintf("🟢 <b>Custom TLDs Updated (%d)</b>\n\n%s\n\nSend any word to check these TLDs.",
			len(merged), formatCustomTLDsGrid(merged))
		if len(invalid) > 0 {
			msg += fmt.Sprintf("\n\n<i>Ignored invalid: %s</i>", html.EscapeString(strings.Join(invalid, ", ")))
		}
		_, _ = b.sendMessage(ctx, chatID, msg)
		return

	case "remove", "del", "rm":
		toRemove, _ := parseCustomTLDs(args[1:])
		if len(toRemove) == 0 {
			_, _ = b.sendMessage(ctx, chatID, "Usage: <code>/custom remove .xyz</code>")
			return
		}
		rmSet := make(map[string]struct{}, len(toRemove))
		for _, t := range toRemove {
			rmSet[t] = struct{}{}
		}
		var kept []string
		for _, t := range b.getCustomTLDs(chatID) {
			if _, drop := rmSet[t]; !drop {
				kept = append(kept, t)
			}
		}
		b.setCustomTLDs(chatID, kept)
		if len(kept) == 0 {
			_, _ = b.sendMessage(ctx, chatID, "🧹 All custom TLDs removed. Send new ones like <code>.com, .xyz</code>.")
			return
		}
		_, _ = b.sendMessage(ctx, chatID, fmt.Sprintf(
			"🟢 <b>Custom TLDs Updated (%d)</b>\n\n%s",
			len(kept), formatCustomTLDsGrid(kept),
		))
		return
	}

	// Default: /custom .com, .xyz, .ai -> replace custom TLD list and enter Custom Mode.
	parsed, invalid := parseCustomTLDs(args)
	if len(parsed) == 0 {
		_, _ = b.sendMessage(ctx, chatID,
			"⚠️ No valid TLDs found.\nExample: <code>/custom .com, .xyz, .ai, .dev</code>")
		return
	}
	b.setCustomTLDs(chatID, parsed)
	msg := fmt.Sprintf(
		"🟢 <b>Custom Mode Active (%d TLDs)</b>\n\n%s\n\n"+
			"Send any word, upload a <code>.txt</code>, or run <code>/scan 3 20000</code>.\n"+
			"Manage: <code>/custom add .io</code> · <code>/custom remove .xyz</code> · /back",
		len(parsed), formatCustomTLDsGrid(parsed),
	)
	if len(invalid) > 0 {
		msg += fmt.Sprintf("\n\n<i>Ignored invalid: %s</i>", html.EscapeString(strings.Join(invalid, ", ")))
	}
	_, _ = b.sendMessage(ctx, chatID, msg)
}

// handleCustomItems handles plain text messages while Custom Mode is active.
func (b *Bot) handleCustomItems(ctx context.Context, chatID int64, rawArgs []string) {
	saved := b.getCustomTLDs(chatID)

	// If no custom TLDs are saved yet, or user sends dot-prefixed extensions (e.g. ".com, .xyz"),
	// treat the message as setting their custom TLD list!
	allDotPrefixed := len(rawArgs) > 0
	for _, raw := range rawArgs {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
		}) {
			if part != "" && !strings.HasPrefix(part, ".") {
				allDotPrefixed = false
				break
			}
		}
	}
	if len(saved) == 0 || allDotPrefixed {
		b.handleCustomCommand(ctx, chatID, rawArgs)
		return
	}

	items := cleanTokens(rawArgs, maxUploadEntries)
	if len(items) == 0 {
		_, _ = b.sendMessage(ctx, chatID, "Send a word like <code>hello</code> to check across your custom TLDs.")
		return
	}

	customSet := make(map[string]struct{}, len(saved))
	for _, t := range saved {
		customSet[t] = struct{}{}
	}

	var bareWords []string
	var exactDomains []string
	var rejected []string

	for _, it := range items {
		if strings.Contains(it, ".") {
			idx := strings.LastIndexByte(it, '.')
			tld := ""
			if idx > 0 && idx < len(it)-1 {
				tld = it[idx+1:]
			}
			if _, ok := customSet[tld]; !ok {
				rejected = append(rejected, it)
				continue
			}
			if rdap.IsValidDomain(it) {
				exactDomains = append(exactDomains, it)
			}
		} else if rdap.IsValidLabel(it) {
			bareWords = append(bareWords, it)
		}
	}

	if len(rejected) > 0 && len(bareWords) == 0 && len(exactDomains) == 0 {
		sample := rejected
		if len(sample) > 5 {
			sample = sample[:5]
		}
		_, _ = b.sendMessage(ctx, chatID, fmt.Sprintf(
			"🚫 Not in your custom TLDs: <code>%s</code>\n\nAdd it via <code>/custom add .tld</code> or switch to /checkall.",
			html.EscapeString(strings.Join(sample, ", ")),
		))
		return
	}

	// Single bare word -> fast clean report across user's custom TLDs.
	if len(bareWords) == 1 && len(exactDomains) == 0 {
		word := bareWords[0]
		scope := fmt.Sprintf("%d custom TLDs", len(saved))
		if len(saved) == 1 {
			scope = "1 custom TLD"
		}
		statusID, _ := b.sendMessage(ctx, chatID, fmt.Sprintf("🔍 Checking <code>%s</code> across %s...", html.EscapeString(word), scope))
		start := time.Now()
		results, err := b.engine.CheckWordWithTLDs(ctx, word, saved)
		elapsed := time.Since(start)
		if err != nil {
			_ = b.editOrSend(ctx, chatID, statusID, fmt.Sprintf("⚠️ Error: %s", html.EscapeString(err.Error())))
			return
		}
		report, availCount, txtBytes := formatSingleWordReport(word, scope, results, elapsed)
		_ = b.editOrSend(ctx, chatID, statusID, report)
		if availCount > txtResponseThreshold {
			fname := makeCleanFilename("custom_"+word, time.Now())
			_ = b.sendDocument(ctx, chatID, fname, txtBytes, fmt.Sprintf("%s · %d available", word, availCount))
		}
		return
	}

	// Expand bare words across custom TLDs + allowed explicit domains.
	domains := make([]string, 0, len(bareWords)*len(saved)+len(exactDomains))
	seenDom := make(map[string]struct{}, len(bareWords)*len(saved)+len(exactDomains))
	for _, w := range bareWords {
		for _, tld := range saved {
			d := w + "." + tld
			if _, ok := seenDom[d]; !ok {
				seenDom[d] = struct{}{}
				domains = append(domains, d)
			}
		}
	}
	for _, d := range exactDomains {
		if _, ok := seenDom[d]; !ok {
			seenDom[d] = struct{}{}
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		_, _ = b.sendMessage(ctx, chatID, "No valid domain names found.")
		return
	}

	label := fmt.Sprintf("custom · %d words × %d TLDs", len(bareWords), len(saved))
	if len(bareWords) == 0 {
		label = fmt.Sprintf("custom · %d domains", len(exactDomains))
	}
	b.runBatchCheck(ctx, chatID, label, "custom", domains, false, len(rejected))
}

// handleDocument downloads a user-uploaded .txt file and checks its contents.
func (b *Bot) handleDocument(rootCtx context.Context, chatID int64, doc *tgDocument, caption string) {
	nameLower := strings.ToLower(doc.FileName)
	if !strings.HasSuffix(nameLower, ".txt") && !strings.HasPrefix(strings.ToLower(doc.MimeType), "text/") {
		_, _ = b.sendMessage(rootCtx, chatID, "📎 Please upload a <code>.txt</code> file (one word or domain per line).")
		return
	}
	if doc.FileSize > maxUploadBytes {
		_, _ = b.sendMessage(rootCtx, chatID, "⚠️ File too large (max 2 MB).")
		return
	}

	statusID, _ := b.sendMessage(rootCtx, chatID, fmt.Sprintf("📥 Reading <code>%s</code>...", html.EscapeString(doc.FileName)))
	rawBytes, err := b.downloadFile(rootCtx, doc.FileID)
	if err != nil {
		_ = b.editOrSend(rootCtx, chatID, statusID, fmt.Sprintf("⚠️ Download failed: %s", html.EscapeString(err.Error())))
		return
	}

	// Strip UTF-8 BOM if present and parse lines cleanly.
	content := strings.TrimPrefix(string(rawBytes), "\xef\xbb\xbf")
	var lines []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	items := cleanTokens(lines, maxUploadEntries)
	if len(items) == 0 {
		_ = b.editOrSend(rootCtx, chatID, statusID, "⚠️ No valid words or domains found in that file.")
		return
	}

	// Mode priority: explicit caption > active mode > auto-detect.
	targetMode := b.getMode(chatID)
	capLower := strings.ToLower(strings.TrimSpace(caption))
	if strings.HasPrefix(capLower, "/check24") {
		targetMode = modeCheck24
	} else if strings.HasPrefix(capLower, "/checkall") {
		targetMode = modeCheckAll
	} else if strings.HasPrefix(capLower, "/custom") {
		targetMode = modeCustom
	} else if targetMode == modeNone {
		dotted := 0
		for _, it := range items {
			if strings.Contains(it, ".") {
				dotted++
			}
		}
		if dotted*2 >= len(items) {
			targetMode = modeCheckAll
		} else {
			targetMode = modeCheck24
		}
	}

	_ = b.editOrSend(rootCtx, chatID, statusID, fmt.Sprintf(
		"📄 Loaded <b>%d</b> entries from <code>%s</code> (%s)",
		len(items), html.EscapeString(doc.FileName), html.EscapeString(targetMode.label()),
	))

	switch targetMode {
	case modeCheckAll:
		b.handleCheckAllItems(rootCtx, chatID, items)
	case modeCustom:
		b.handleCustomItems(rootCtx, chatID, items)
	default:
		b.handleCheck24Items(rootCtx, chatID, items)
	}
}

// runBatchCheck executes either direct parallel RDAP (<= 75 domains) or 2-stage DNS -> RDAP (> 75 domains).
func (b *Bot) runBatchCheck(rootCtx context.Context, chatID int64, label, fileTag string, domains []string, strict24 bool, skippedCount int) {
	// Fast direct RDAP path (don't steal active scan slot for small quick checks).
	if len(domains) <= directRDAPBatchLimit {
		statusID, _ := b.sendMessage(rootCtx, chatID, fmt.Sprintf("🔍 Checking <b>%d</b> domains...", len(domains)))
		start := time.Now()
		results := b.engine.CheckDomainsParallel(rootCtx, domains, strict24)
		elapsed := time.Since(start)

		var avail, taken, unknown []rdap.Info
		for _, r := range results {
			switch r.Status {
			case rdap.StatusAvailable:
				avail = append(avail, r)
			case rdap.StatusTaken:
				taken = append(taken, r)
			default:
				unknown = append(unknown, r)
			}
		}

		sendTxt := len(results) > txtResponseThreshold || len(avail) > txtResponseThreshold
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("🔍 <b>%s</b> · %.1fs\n", html.EscapeString(label), elapsed.Seconds()))
		sb.WriteString(fmt.Sprintf("✅ %d available  ·  ❌ %d taken", len(avail), len(taken)))
		if len(unknown) > 0 {
			sb.WriteString(fmt.Sprintf("  ·  ⚠️ %d unknown", len(unknown)))
		}
		if skippedCount > 0 {
			sb.WriteString(fmt.Sprintf("  ·  %d skipped", skippedCount))
		}
		sb.WriteString("\n\n")

		if !sendTxt {
			if len(avail) > 0 {
				sb.WriteString(fmt.Sprintf("<b>✅ Available (%d)</b>\n", len(avail)))
				for _, r := range avail {
					note := ""
					if r.Note != "" {
						note = " <i>(" + html.EscapeString(r.Note) + ")</i>"
					}
					sb.WriteString(fmt.Sprintf("<code>%s</code>%s\n", html.EscapeString(r.Domain), note))
				}
				sb.WriteString("\n")
			}
			if len(taken) > 0 {
				sb.WriteString(fmt.Sprintf("<b>❌ Taken (%d)</b>\n", len(taken)))
				for _, r := range taken {
					extra := ""
					if r.ExpiresAt != "" && len(r.ExpiresAt) >= 10 {
						extra = fmt.Sprintf(" <i>(exp %s)</i>", html.EscapeString(r.ExpiresAt[:10]))
					}
					sb.WriteString(fmt.Sprintf("<code>%s</code>%s\n", html.EscapeString(r.Domain), extra))
				}
			}
			if len(unknown) > 0 {
				sb.WriteString(fmt.Sprintf("\n<b>⚠️ Unknown (%d)</b>\n", len(unknown)))
				for _, r := range unknown {
					sb.WriteString(fmt.Sprintf("<code>%s</code> — %s\n", html.EscapeString(r.Domain), html.EscapeString(r.Error)))
				}
			}
			_ = b.editOrSend(rootCtx, chatID, statusID, sb.String())
			return
		}

		// > 20 results: concise preview + .txt attachment.
		if len(avail) > 0 {
			sb.WriteString("<b>🏆 Available Preview</b>\n")
			lim := len(avail)
			if lim > txtResponseThreshold {
				lim = txtResponseThreshold
			}
			for i := 0; i < lim; i++ {
				sb.WriteString(fmt.Sprintf("%2d. <code>%s</code>\n", i+1, html.EscapeString(avail[i].Domain)))
			}
		} else {
			sb.WriteString("No available domains found in this batch.\n")
		}
		sb.WriteString("\n📎 Full list attached below (<code>.txt</code>).")
		_ = b.editOrSend(rootCtx, chatID, statusID, sb.String())

		txtData := buildRDAPTxtReport(label, avail, taken, unknown)
		fname := makeCleanFilename(fileTag, time.Now())
		_ = b.sendDocument(rootCtx, chatID, fname, txtData,
			fmt.Sprintf("✅ %d available · ❌ %d taken · %d total", len(avail), len(taken), len(results)))
		return
	}

	// Large batch (> 75 domains) -> cancellable 2-stage fast DNS -> RDAP scan.
	scanCtx, cancel := context.WithCancel(rootCtx)
	b.setActive(chatID, cancel)
	defer func() {
		cancel()
		b.clearActive(chatID)
	}()

	b.runTwoStageScan(rootCtx, scanCtx, chatID, label, fileTag, domains, !strict24, b.cfg.DefaultVerify, skippedCount)
}

// handleScanLength handles /scan <N> or /scan <min>-<max> [count] [custom] [.tld...]
// across either the chat's custom TLDs (when in Custom Mode or 'custom' is passed) or the 24 saved TLDs.
func (b *Bot) handleScanLength(rootCtx context.Context, chatID int64, args []string) {
	inCustom := b.getMode(chatID) == modeCustom
	inAny := b.getMode(chatID) == modeCheckAll

	if len(args) == 0 {
		scopeHint := "24 TLDs"
		if inCustom {
			if saved := b.getCustomTLDs(chatID); len(saved) > 0 {
				scopeHint = fmt.Sprintf("%d custom TLDs", len(saved))
			} else {
				scopeHint = "Custom TLDs"
			}
		}
		_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf(
			"⚡ <b>Length Scan (%s)</b>\n\n"+
				"<code>/scan 1</code> — All 1-char combos\n"+
				"<code>/scan 2</code> — All 2-char combos\n"+
				"<code>/scan 3 20000</code> — 3-char sample\n"+
				"<code>/scan 4-5 20000</code> — 4 &amp; 5 char sample\n\n"+
				"Tip: Works with your /custom TLDs automatically in Custom Mode, or pass <code>custom</code> (e.g. <code>/scan 3 20000 custom</code>).",
			html.EscapeString(scopeHint),
		))
		return
	}

	lengths, err := parseLengthSpec(args[0])
	if err != nil {
		_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf("⚠️ Invalid length <code>%s</code> — try <code>/scan 1</code>, <code>/scan 2</code>, or <code>/scan 4-5</code>.",
			html.EscapeString(args[0])))
		return
	}

	useCustom := inCustom
	count := 10000
	var explicitTLDs []string

	for _, a := range args[1:] {
		la := strings.ToLower(strings.Trim(a, ",;"))
		if la == "" {
			continue
		}
		if la == "custom" {
			useCustom = true
			continue
		}
		if strings.HasPrefix(la, ".") && len(la) > 1 {
			ext := strings.TrimPrefix(la, ".")
			if !inCustom && !inAny && !useCustom && !rdap.IsAllowedTLD(ext) {
				_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf(
					"🚫 <code>.%s</code> is not in your 24 saved TLDs.\nSwitch to /custom or /checkall to scan any TLD.",
					html.EscapeString(ext),
				))
				return
			}
			if len(ext) < 2 || !rdap.IsValidLabel(ext) {
				_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf("⚠️ Invalid extension <code>.%s</code>.", html.EscapeString(ext)))
				return
			}
			explicitTLDs = append(explicitTLDs, ext)
		} else if n, err := strconv.Atoi(la); err == nil && n > 0 {
			count = n
		}
	}
	if count > b.cfg.MaxScanCount {
		count = b.cfg.MaxScanCount
	}

	var tlds []string
	allowAnyTLD := false
	scope := "24 TLDs"
	fileTag := "scan_" + args[0]

	switch {
	case len(explicitTLDs) > 0:
		tlds = explicitTLDs
		for _, ext := range explicitTLDs {
			if !rdap.IsAllowedTLD(ext) {
				allowAnyTLD = true
				break
			}
		}
		if len(explicitTLDs) == 1 {
			scope = "." + explicitTLDs[0]
			fileTag += "_" + explicitTLDs[0]
		} else {
			scope = fmt.Sprintf("%d TLDs", len(explicitTLDs))
			fileTag += "_custom"
		}
	case useCustom:
		saved := b.getCustomTLDs(chatID)
		if len(saved) == 0 {
			_, _ = b.sendMessage(rootCtx, chatID,
				"⚠️ No custom TLDs saved yet.\nSet them first: <code>/custom .com, .xyz, .ai</code> (or /back to scan the 24 default TLDs).")
			return
		}
		tlds = saved
		allowAnyTLD = true
		if len(saved) == 1 {
			scope = "." + saved[0]
			fileTag += "_" + saved[0]
		} else {
			scope = fmt.Sprintf("%d custom TLDs", len(saved))
			fileTag += "_custom"
		}
	default:
		tlds = rdap.AllowedTLDs
	}

	domains, exhaustive, err := generator.GenerateByLengths(lengths, tlds, count, maxExhaustiveScan, 0)
	if err != nil {
		_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf("⚠️ %s", html.EscapeString(err.Error())))
		return
	}

	tag := "sampled"
	if exhaustive {
		tag = "all combos"
	}
	label := fmt.Sprintf("/scan %s · %s (%s)", args[0], scope, tag)

	verifyLimit := b.cfg.DefaultVerify
	if len(domains) <= 2000 {
		verifyLimit = 80
	}

	scanCtx, cancel := context.WithCancel(rootCtx)
	b.setActive(chatID, cancel)
	defer func() {
		cancel()
		b.clearActive(chatID)
	}()

	b.runTwoStageScan(rootCtx, scanCtx, chatID, label, fileTag, domains, allowAnyTLD, verifyLimit, 0)
}

func parseLengthSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if strings.Contains(spec, "-") {
		parts := strings.Split(spec, "-")
		if len(parts) != 2 {
			return nil, fmt.Errorf("use single number or range like 4-5")
		}
		lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("invalid range numbers")
		}
		if lo > hi {
			lo, hi = hi, lo
		}
		if lo < 1 || hi > 15 {
			return nil, fmt.Errorf("lengths must be between 1 and 15")
		}
		var out []int
		for i := lo; i <= hi; i++ {
			out = append(out, i)
		}
		return out, nil
	}

	n, err := strconv.Atoi(spec)
	if err != nil {
		return nil, fmt.Errorf("expected number like 1, 2, or 4-5")
	}
	if n < 1 || n > 15 {
		return nil, fmt.Errorf("length must be between 1 and 15")
	}
	return []int{n}, nil
}

func (b *Bot) handleScanMode(rootCtx context.Context, chatID int64, mode generator.Mode, pattern string, args []string) {
	count := 10000
	clean := true
	tld := "com"
	inCustom := b.getMode(chatID) == modeCustom
	inAny := b.getMode(chatID) == modeCheckAll
	tldExplicit := false

	if mode == generator.ModePattern {
		if idx := strings.LastIndexByte(pattern, '.'); idx > 0 && idx < len(pattern)-1 {
			tld = generator.NormalizeTLD(pattern[idx+1:])
			tldExplicit = true
		}
	}

	for _, a := range args {
		la := strings.ToLower(a)
		if la == "all" || la == "raw" {
			clean = false
		} else if strings.HasPrefix(la, ".") && len(la) > 1 {
			tld = strings.TrimPrefix(la, ".")
			tldExplicit = true
		} else if n, err := strconv.Atoi(la); err == nil && n > 0 {
			count = n
		}
	}
	if count > b.cfg.MaxScanCount {
		count = b.cfg.MaxScanCount
	}

	// If in Custom Mode without an explicit TLD, default to the user's first saved custom TLD.
	if inCustom && !tldExplicit {
		if saved := b.getCustomTLDs(chatID); len(saved) > 0 {
			tld = saved[0]
		}
	}

	allowAnyTLD := inCustom || inAny
	if !allowAnyTLD && !rdap.IsAllowedTLD(tld) {
		_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf("🚫 <code>.%s</code> is not in your 24 saved TLDs. Tap /tlds or use /custom.", html.EscapeString(tld)))
		return
	}
	if len(tld) < 2 || !rdap.IsValidLabel(tld) {
		_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf("⚠️ Invalid extension <code>.%s</code>.", html.EscapeString(tld)))
		return
	}

	domains, err := generator.Generate(generator.Options{
		Mode:    mode,
		Pattern: pattern,
		TLD:     tld,
		Count:   count,
		Clean:   clean,
	})
	if err != nil {
		_, _ = b.sendMessage(rootCtx, chatID, fmt.Sprintf("⚠️ %s", html.EscapeString(err.Error())))
		return
	}

	label := fmt.Sprintf("/scan%s · .%s", strings.TrimSuffix(string(mode), "l"), tld)
	fileTag := string(mode) + "_" + tld
	if mode == generator.Mode4C {
		label = fmt.Sprintf("/scan4 · .%s", tld)
	} else if mode == generator.ModePattern {
		label = fmt.Sprintf("/pattern %s", pattern)
		fileTag = "pattern_" + pattern
	}

	scanCtx, cancel := context.WithCancel(rootCtx)
	b.setActive(chatID, cancel)
	defer func() {
		cancel()
		b.clearActive(chatID)
	}()

	b.runTwoStageScan(rootCtx, scanCtx, chatID, label, fileTag, domains, allowAnyTLD, b.cfg.DefaultVerify, 0)
}

func (b *Bot) runTwoStageScan(rootCtx, scanCtx context.Context, chatID int64, label, fileTag string, domains []string, allowAnyTLD bool, verifyLimit int, skippedCount int) {
	escapedLabel := html.EscapeString(label)
	statusMsgID, _ := b.sendMessage(rootCtx, chatID, fmt.Sprintf(
		"⚡ <b>Scanning %d domains</b>\n<code>%s</code>", len(domains), escapedLabel,
	))

	var lastEdit time.Time
	summary := b.engine.Scan(scanCtx, domains, scanner.Options{
		VerifyLimit: verifyLimit,
		AllowAnyTLD: allowAnyTLD,
		OnProgress: func(p scanner.Progress) {
			if statusMsgID == 0 || p.Stage == "done" {
				return
			}
			if time.Since(lastEdit) < 1200*time.Millisecond {
				return
			}
			lastEdit = time.Now()
			var txt string
			if p.Stage == "dns" {
				pct := 0
				if p.Total > 0 {
					pct = (p.DNSScanned * 100) / p.Total
				}
				txt = fmt.Sprintf(
					"⚡ <b>DNS Scan</b> · %d%% (%d/%d)\n%.0f/s · %d open hits · %.1fs",
					pct, p.DNSScanned, p.Total, p.DNSQPS, p.DNSNXDomain, p.Elapsed.Seconds(),
				)
			} else {
				txt = fmt.Sprintf(
					"🔎 <b>Verifying Top %d via RDAP</b> · %d/%d\n✅ %d confirmed · %.1fs",
					p.RDAPTarget, p.RDAPChecked, p.RDAPTarget, p.VerifiedAvail, p.Elapsed.Seconds(),
				)
			}
			_ = b.editMessage(rootCtx, chatID, statusMsgID, txt)
		},
	})

	if scanCtx.Err() != nil {
		_ = b.editOrSend(rootCtx, chatID, statusMsgID, "⏹ Scan stopped.")
		return
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("✅ <b>Scan Done</b> · <code>%s</code>\n\n", escapedLabel))
	sb.WriteString(fmt.Sprintf("Checked: <b>%d</b> in <b>%.1fs</b> (%.0f/s)\n",
		summary.Total, summary.TotalElapsed.Seconds(), summary.DNSQPS))
	sb.WriteString(fmt.Sprintf("DNS Open: <b>%d</b>  ·  RDAP Verified: <b>%d/%d</b>",
		summary.DNSNXDomain, len(summary.VerifiedAvailable), summary.RDAPChecked))
	if summary.RDAPUnknown > 0 {
		sb.WriteString(fmt.Sprintf(" (%d throttled)", summary.RDAPUnknown))
	}
	if skippedCount > 0 {
		sb.WriteString(fmt.Sprintf("  ·  %d skipped", skippedCount))
	}
	sb.WriteString("\n\n")

	totalCandidates := len(summary.AllDNSCandidates)
	sendTxt := len(summary.VerifiedAvailable) > txtResponseThreshold || totalCandidates > txtResponseThreshold

	if len(summary.VerifiedAvailable) == 0 {
		sb.WriteString("No RDAP-verified available domains in this batch.")
	} else {
		sb.WriteString("<b>🏆 Top Available</b>\n")
		limit := len(summary.VerifiedAvailable)
		if limit > txtResponseThreshold {
			limit = txtResponseThreshold
		}
		for i := 0; i < limit; i++ {
			sb.WriteString(fmt.Sprintf("%2d. <code>%s</code>\n", i+1, html.EscapeString(summary.VerifiedAvailable[i].Domain)))
		}
		if sendTxt {
			sb.WriteString("\n📎 Full list attached below (<code>.txt</code>).")
		}
	}

	_ = b.editOrSend(rootCtx, chatID, statusMsgID, sb.String())

	if sendTxt {
		txtData := buildScanTxtReport(label, summary)
		fname := makeCleanFilename(fileTag, time.Now())
		_ = b.sendDocument(rootCtx, chatID, fname, txtData,
			fmt.Sprintf("✅ %d RDAP-verified · %d DNS candidates", len(summary.VerifiedAvailable), totalCandidates))
	}
}

func formatSingleWordReport(word, scopeLabel string, results []rdap.Info, elapsed time.Duration) (string, int, []byte) {
	var avail, taken, unknown []string
	usedDNS := false
	for _, r := range results {
		if r.Note == "DNS" {
			usedDNS = true
		}
		switch r.Status {
		case rdap.StatusAvailable:
			avail = append(avail, r.Domain)
		case rdap.StatusTaken:
			taken = append(taken, r.Domain)
		default:
			unknown = append(unknown, fmt.Sprintf("%s (%s)", r.Domain, r.Error))
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("🔍 <b>%s</b> · %s · %.1fs\n\n", html.EscapeString(word), html.EscapeString(scopeLabel), elapsed.Seconds()))

	sb.WriteString(fmt.Sprintf("<b>✅ Available (%d)</b>\n", len(avail)))
	if len(avail) == 0 {
		sb.WriteString("None\n")
	} else {
		// 2 per line with <code> chips -> clean mobile layout & 1-tap copy per domain.
		for i := 0; i < len(avail); i += 2 {
			if i+1 < len(avail) {
				sb.WriteString(fmt.Sprintf("<code>%s</code>   <code>%s</code>\n",
					html.EscapeString(avail[i]), html.EscapeString(avail[i+1])))
			} else {
				sb.WriteString(fmt.Sprintf("<code>%s</code>\n", html.EscapeString(avail[i])))
			}
		}
	}

	sb.WriteString(fmt.Sprintf("\n<b>❌ Taken (%d)</b>\n", len(taken)))
	if len(taken) == 0 {
		sb.WriteString("None\n")
	} else {
		for i := 0; i < len(taken); i += 3 {
			end := i + 3
			if end > len(taken) {
				end = len(taken)
			}
			sb.WriteString(html.EscapeString(strings.Join(taken[i:end], ", ")) + "\n")
		}
	}

	if len(unknown) > 0 {
		sb.WriteString(fmt.Sprintf("\n<b>⚠️ Unverified (%d)</b>\n", len(unknown)))
		sb.WriteString(html.EscapeString(strings.Join(unknown, ", ")) + "\n")
	}
	if usedDNS {
		sb.WriteString("\n<i>⚡ DNS fallback used for rate-limited registries.</i>\n")
	}

	var buf bytes.Buffer
	buf.WriteString(fmt.Sprintf("# %s (24 saved TLDs)\n\n", word))
	buf.WriteString(fmt.Sprintf("=== AVAILABLE (%d) ===\n", len(avail)))
	for _, d := range avail {
		buf.WriteString(d + "\n")
	}
	buf.WriteString(fmt.Sprintf("\n=== TAKEN (%d) ===\n", len(taken)))
	for _, d := range taken {
		buf.WriteString(d + "\n")
	}
	if len(unknown) > 0 {
		buf.WriteString(fmt.Sprintf("\n=== UNVERIFIED (%d) ===\n", len(unknown)))
		for _, d := range unknown {
			buf.WriteString(d + "\n")
		}
	}
	return sb.String(), len(avail), buf.Bytes()
}

func buildRDAPTxtReport(label string, avail, taken, unknown []rdap.Info) []byte {
	var buf bytes.Buffer
	buf.WriteString(fmt.Sprintf("# %s\n", label))
	buf.WriteString(fmt.Sprintf("# Available: %d | Taken: %d | Unknown: %d\n\n", len(avail), len(taken), len(unknown)))

	buf.WriteString(fmt.Sprintf("=== AVAILABLE (%d) ===\n", len(avail)))
	for _, r := range avail {
		if r.Note != "" {
			buf.WriteString(fmt.Sprintf("%s\t(%s)\n", r.Domain, r.Note))
		} else {
			buf.WriteString(r.Domain + "\n")
		}
	}

	buf.WriteString(fmt.Sprintf("\n=== TAKEN (%d) ===\n", len(taken)))
	for _, r := range taken {
		if r.ExpiresAt != "" && len(r.ExpiresAt) >= 10 {
			buf.WriteString(fmt.Sprintf("%s\texp=%s\n", r.Domain, r.ExpiresAt[:10]))
		} else {
			buf.WriteString(r.Domain + "\n")
		}
	}

	if len(unknown) > 0 {
		buf.WriteString(fmt.Sprintf("\n=== UNKNOWN (%d) ===\n", len(unknown)))
		for _, r := range unknown {
			buf.WriteString(fmt.Sprintf("%s\t%s\n", r.Domain, r.Error))
		}
	}
	return buf.Bytes()
}

func buildScanTxtReport(label string, s scanner.Summary) []byte {
	var buf bytes.Buffer
	buf.WriteString(fmt.Sprintf("# %s\n", label))
	buf.WriteString(fmt.Sprintf("# Checked: %d in %.1fs | DNS Open: %d | RDAP Verified: %d/%d\n\n",
		s.Total, s.TotalElapsed.Seconds(), s.DNSNXDomain, len(s.VerifiedAvailable), s.RDAPChecked))

	buf.WriteString(fmt.Sprintf("=== RDAP-VERIFIED AVAILABLE (%d) ===\n", len(s.VerifiedAvailable)))
	verifiedSet := make(map[string]struct{}, len(s.VerifiedAvailable))
	for _, c := range s.VerifiedAvailable {
		verifiedSet[c.Domain] = struct{}{}
		buf.WriteString(c.Domain + "\n")
	}

	remaining := len(s.AllDNSCandidates) - len(s.VerifiedAvailable)
	if remaining > 0 {
		buf.WriteString(fmt.Sprintf("\n=== DNS-OPEN CANDIDATES (%d) ===\n", remaining))
		for _, c := range s.AllDNSCandidates {
			if _, ok := verifiedSet[c.Domain]; ok {
				continue
			}
			buf.WriteString(c.Domain + "\n")
		}
	}
	return buf.Bytes()
}

func makeCleanFilename(tag string, now time.Time) string {
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToLower(tag) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
			prevUnderscore = false
		} else if !prevUnderscore {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	clean := strings.Trim(b.String(), "_-")
	if len(clean) > 24 {
		clean = clean[:24]
	}
	if clean == "" {
		clean = "domains"
	}
	return fmt.Sprintf("%s_%s.txt", clean, now.Format("150405"))
}

func truncateTelegramText(s string) string {
	if len(s) <= maxTelegramChars {
		return s
	}
	// Truncate cleanly on a newline boundary so we never split an HTML tag.
	cut := strings.LastIndexByte(s[:maxTelegramChars], '\n')
	if cut < maxTelegramChars/2 {
		cut = maxTelegramChars
	}
	return s[:cut] + "\n..."
}

func (b *Bot) setActive(chatID int64, cancel context.CancelFunc) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if prev, ok := b.active[chatID]; ok {
		prev()
	}
	b.active[chatID] = cancel
}

func (b *Bot) cancelActive(chatID int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if prev, ok := b.active[chatID]; ok {
		prev()
		delete(b.active, chatID)
		return true
	}
	return false
}

func (b *Bot) clearActive(chatID int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.active, chatID)
}

func (b *Bot) editOrSend(ctx context.Context, chatID, msgID int64, text string) error {
	if msgID != 0 {
		return b.editMessage(ctx, chatID, msgID, text)
	}
	_, err := b.sendMessage(ctx, chatID, text)
	return err
}

func (b *Bot) downloadFile(ctx context.Context, fileID string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.baseURL+"/getFile?file_id="+fileID, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var payload struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		Result      struct {
			FilePath string `json:"file_path"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	if !payload.OK || payload.Result.FilePath == "" {
		return nil, fmt.Errorf("telegram getFile failed: %s", payload.Description)
	}

	fileReq, err := http.NewRequestWithContext(ctx, http.MethodGet, b.fileBaseURL+"/"+payload.Result.FilePath, nil)
	if err != nil {
		return nil, err
	}
	fileResp, err := b.client.Do(fileReq)
	if err != nil {
		return nil, err
	}
	defer fileResp.Body.Close()
	if fileResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download HTTP %d", fileResp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(fileResp.Body, maxUploadBytes+1))
}

func (b *Bot) getMe(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.baseURL+"/getMe", nil)
	if err != nil {
		return "", err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var payload struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		Result      struct {
			Username string `json:"username"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", err
	}
	if !payload.OK {
		return "", fmt.Errorf("telegram getMe failed: %s", payload.Description)
	}
	return payload.Result.Username, nil
}

func (b *Bot) setMyCommands(ctx context.Context) error {
	body, _ := json.Marshal(map[string]any{
		"commands": []map[string]string{
			{"command": "check24", "description": "Check words across 24 TLDs"},
			{"command": "custom", "description": "Set your own custom TLDs"},
			{"command": "checkall", "description": "Check any domain (e.g. hello.cool)"},
			{"command": "back", "description": "Exit mode or stop scan"},
			{"command": "scan", "description": "Length scan: /scan 1, 2, 4-5"},
			{"command": "tlds", "description": "View 24 saved extensions"},
			{"command": "help", "description": "Quick guide"},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.baseURL+"/setMyCommands", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return nil
}

func (b *Bot) getUpdates(ctx context.Context, offset int64) ([]tgUpdate, error) {
	url := fmt.Sprintf("%s/getUpdates?timeout=30&offset=%d", b.baseURL, offset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var payload struct {
		OK          bool       `json:"ok"`
		Result      []tgUpdate `json:"result"`
		Description string     `json:"description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	if !payload.OK {
		return nil, fmt.Errorf("telegram API error: %s", payload.Description)
	}
	return payload.Result, nil
}

func (b *Bot) sendMessage(ctx context.Context, chatID int64, text string) (int64, error) {
	body, _ := json.Marshal(map[string]any{
		"chat_id":                  chatID,
		"text":                     truncateTelegramText(text),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.baseURL+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		log.Printf("sendMessage error: %v", err)
		return 0, err
	}
	defer resp.Body.Close()

	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		Result      struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if !out.OK {
		log.Printf("sendMessage API error: %s", out.Description)
	}
	return out.Result.MessageID, nil
}

func (b *Bot) editMessage(ctx context.Context, chatID, messageID int64, text string) error {
	body, _ := json.Marshal(map[string]any{
		"chat_id":                  chatID,
		"message_id":               messageID,
		"text":                     truncateTelegramText(text),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.baseURL+"/editMessageText", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if !out.OK && out.Description != "" && !strings.Contains(out.Description, "message is not modified") {
		log.Printf("editMessage API error: %s", out.Description)
	}
	return nil
}

func (b *Bot) sendDocument(ctx context.Context, chatID int64, filename string, data []byte, caption string) error {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	if caption != "" {
		_ = mw.WriteField("caption", caption)
	}
	part, err := mw.CreateFormFile("document", filename)
	if err != nil {
		return err
	}
	if _, err := part.Write(data); err != nil {
		return err
	}
	_ = mw.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.baseURL+"/sendDocument", &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := b.client.Do(req)
	if err != nil {
		log.Printf("sendDocument error: %v", err)
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return nil
}
