package generator

import (
	"fmt"
	"math/rand/v2"
	"strings"
)

// Mode selects the domain generation strategy.
type Mode string

const (
	Mode5L      Mode = "5l"      // Pronounceable 5-letter brandable domains
	Mode4C      Mode = "4c"      // 4-character alphanumeric domains (letters + digits)
	ModePattern Mode = "pattern" // Custom pattern (c, v, l, n, a, ?, or literal chars)
)

// Options configures domain generation.
type Options struct {
	Mode    Mode
	Pattern string // Used when Mode == ModePattern
	TLD     string // Default: "com" (without leading dot)
	Count   int    // Max number of unique domains to generate
	Clean   bool   // For 4c: avoid ambiguous chars (0/o, 1/l/i); for 5l: stricter brand filter
	Prefix  string // Optional required prefix
	Suffix  string // Optional required suffix
	Seed    uint64 // Optional deterministic seed (0 = random)
}

var (
	vowels       = []byte("aeiou")
	consonants   = []byte("bcdfghjklmnprstvwz")
	endConsonant = []byte("bcdfgklmnprstvxz")
	allLetters   = []byte("abcdefghijklmnopqrstuvwxyz")
	allDigits    = []byte("0123456789")
	allAlnum     = []byte("abcdefghijklmnopqrstuvwxyz0123456789")

	// Clean sets exclude easily confused characters (0/o, 1/l/i).
	cleanLetters = []byte("abcdefghjkmnpqrstuvwxyz")
	cleanDigits  = []byte("23456789")

	// Natural English onset clusters (CC at word start).
	onsetClusters = []string{
		"bl", "br", "ch", "cl", "cr", "dr", "fl", "fr", "gl", "gr",
		"pl", "pr", "sc", "sh", "sk", "sl", "sm", "sn", "sp", "st",
		"sw", "tr", "tw",
	}

	// Natural English medial clusters (CC between vowels).
	medialClusters = []string{
		"bl", "br", "ch", "ck", "cl", "cr", "ct", "dr", "fl", "fr",
		"ft", "gl", "gr", "ld", "lk", "lm", "lp", "lt", "mb", "mp",
		"nd", "ng", "nk", "nt", "pl", "pr", "pt", "rb", "rc", "rd",
		"rk", "rl", "rm", "rn", "rp", "rs", "rt", "rv", "sc", "sh",
		"sk", "sl", "sm", "sn", "sp", "st", "tr", "vr", "xt",
	}

	// Smooth vowel digraphs (VV).
	vowelPairs = []string{
		"ai", "au", "ea", "ei", "ia", "ie", "io", "oa", "oi", "oo", "ou", "ui",
	}

	// Awkward bigrams to reject in pronounceable 5-letter generation.
	awkwardBigrams = map[string]bool{
		"wu": true, "yi": true, "ji": true, "vu": true, "uu": true,
		"ii": true, "aa": true, "fv": true, "vf": true, "zv": true,
		"vz": true, "bw": true, "cw": true, "fw": true, "gw": true,
		"hw": true, "jw": true, "kw": true, "mw": true, "nw": true,
		"pw": true, "vw": true, "zw": true, "hj": true, "jh": true,
		"wh": true, "xj": true, "jx": true, "zx": true, "xz": true,
	}

	premiumChars = map[byte]bool{
		'a': true, 'e': true, 'i': true, 'o': true,
		'k': true, 'l': true, 'm': true, 'n': true,
		'r': true, 's': true, 't': true, 'v': true, 'z': true,
	}

	niceEndings = map[byte]bool{
		'a': true, 'o': true, 'i': true, 'e': true,
		'n': true, 'r': true, 's': true, 'l': true, 'k': true, 'x': true,
	}
)

// NormalizeTLD strips leading dots and lowercases the TLD.
func NormalizeTLD(tld string) string {
	tld = strings.ToLower(strings.TrimSpace(tld))
	tld = strings.TrimPrefix(tld, ".")
	if tld == "" {
		return "com"
	}
	return tld
}

// Generate produces up to opts.Count unique domains (e.g. "kavel.com").
func Generate(opts Options) ([]string, error) {
	if opts.Count <= 0 {
		return nil, fmt.Errorf("count must be > 0")
	}
	tld := NormalizeTLD(opts.TLD)
	prefix := strings.ToLower(strings.TrimSpace(opts.Prefix))
	suffix := strings.ToLower(strings.TrimSpace(opts.Suffix))

	var rng *rand.Rand
	if opts.Seed != 0 {
		rng = rand.New(rand.NewPCG(opts.Seed, opts.Seed^0x9e3779b97f4a7c15))
	} else {
		rng = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	}

	if opts.Mode == ModePattern {
		pat := strings.ToLower(strings.TrimSpace(opts.Pattern))
		if pat == "" {
			return nil, fmt.Errorf("pattern is required for pattern mode")
		}
		// Allow inline TLD in pattern like "cvcvc.dev"
		if idx := strings.LastIndex(pat, "."); idx > 0 && idx < len(pat)-1 {
			tld = NormalizeTLD(pat[idx+1:])
			pat = pat[:idx]
		}
		return generatePattern(rng, pat, tld, opts.Count, opts.Clean)
	}

	results := make([]string, 0, opts.Count)
	seen := make(map[string]struct{}, opts.Count)
	maxAttempts := opts.Count * 25
	if maxAttempts < 10000 {
		maxAttempts = 10000
	}

	for attempts := 0; len(results) < opts.Count && attempts < maxAttempts; attempts++ {
		var label string
		switch opts.Mode {
		case Mode5L:
			label = gen5L(rng, opts.Clean)
		case Mode4C:
			label = gen4C(rng, opts.Clean)
		default:
			return nil, fmt.Errorf("unsupported mode: %q", opts.Mode)
		}

		if prefix != "" && !strings.HasPrefix(label, prefix) {
			if len(prefix) < len(label) {
				label = prefix + label[len(prefix):]
			} else {
				continue
			}
		}
		if suffix != "" && !strings.HasSuffix(label, suffix) {
			if len(suffix) < len(label) {
				label = label[:len(label)-len(suffix)] + suffix
			} else {
				continue
			}
		}

		if opts.Mode == Mode5L && !isPronounceable5L(label, opts.Clean) {
			continue
		}
		if opts.Mode == Mode4C && !isValid4C(label) {
			continue
		}

		if _, exists := seen[label]; exists {
			continue
		}
		seen[label] = struct{}{}
		results = append(results, label+"."+tld)
	}

	return results, nil
}

func pickByte(rng *rand.Rand, pool []byte) byte {
	return pool[rng.IntN(len(pool))]
}

func pickStr(rng *rand.Rand, pool []string) string {
	return pool[rng.IntN(len(pool))]
}

// gen5L synthesizes a pronounceable 5-letter candidate using natural syllable templates.
func gen5L(rng *rand.Rand, strict bool) string {
	r := rng.IntN(100)
	var b [5]byte

	switch {
	case r < 42: // CVCVC (classic brandable: kaven, zomir, tavel)
		b[0] = pickByte(rng, consonants)
		b[1] = pickByte(rng, vowels)
		b[2] = pickByte(rng, consonants)
		b[3] = pickByte(rng, vowels)
		b[4] = pickByte(rng, endConsonant)
	case r < 66: // CVCCV (natural medial cluster: kanto, mardo, lento)
		cl := pickStr(rng, medialClusters)
		b[0] = pickByte(rng, consonants)
		b[1] = pickByte(rng, vowels)
		b[2] = cl[0]
		b[3] = cl[1]
		b[4] = pickByte(rng, vowels)
	case r < 80: // CCVCV (onset cluster: bravo, trino, plena)
		cl := pickStr(rng, onsetClusters)
		b[0] = cl[0]
		b[1] = cl[1]
		b[2] = pickByte(rng, vowels)
		b[3] = pickByte(rng, consonants)
		b[4] = pickByte(rng, vowels)
	case r < 91: // VCVCV (smooth vowel-start: orima, elora, avino)
		b[0] = pickByte(rng, vowels)
		b[1] = pickByte(rng, consonants)
		b[2] = pickByte(rng, vowels)
		b[3] = pickByte(rng, consonants)
		b[4] = pickByte(rng, vowels)
	default: // CVVCV (smooth vowel pair: kaivo, loira, neura)
		vp := pickStr(rng, vowelPairs)
		b[0] = pickByte(rng, consonants)
		b[1] = vp[0]
		b[2] = vp[1]
		b[3] = pickByte(rng, consonants)
		b[4] = pickByte(rng, vowels)
	}

	if strict && b[0] == b[2] && b[1] == b[3] {
		// Avoid overly repetitive baby-talk like "babab"
		b[2] = pickByte(rng, consonants)
	}
	return string(b[:])
}

func isPronounceable5L(s string, strict bool) bool {
	if len(s) != 5 {
		return false
	}
	for i := 0; i < 5; i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	for i := 0; i < 4; i++ {
		if awkwardBigrams[s[i:i+2]] {
			return false
		}
		// Reject identical consecutive consonants/vowels in strict mode except nice doubles
		if strict && s[i] == s[i+1] && s[i] != 'o' && s[i] != 'e' && s[i] != 'l' && s[i] != 's' && s[i] != 't' && s[i] != 'r' && s[i] != 'n' {
			return false
		}
	}
	// Reject 3 identical letters in a label
	var counts [26]int
	for i := 0; i < 5; i++ {
		c := s[i] - 'a'
		counts[c]++
		if counts[c] >= 3 {
			return false
		}
	}
	return true
}

// gen4C generates a 4-character alphanumeric label (always mixed letters + digits).
func gen4C(rng *rand.Rand, clean bool) string {
	letters := allLetters
	digits := allDigits
	if clean {
		letters = cleanLetters
		digits = cleanDigits
	}

	// Prioritize clean 3-letter + 1-digit templates (most brandable & readable like k4vx, vox7),
	// plus 2-letter + 2-digit templates (still very abundant on .com).
	r := rng.IntN(100)
	var b [4]byte
	switch {
	case r < 22: // LNLL e.g. k4vx
		b[0] = pickByte(rng, letters)
		b[1] = pickByte(rng, digits)
		b[2] = pickByte(rng, letters)
		b[3] = pickByte(rng, letters)
	case r < 44: // LLNL e.g. kv4x
		b[0] = pickByte(rng, letters)
		b[1] = pickByte(rng, letters)
		b[2] = pickByte(rng, digits)
		b[3] = pickByte(rng, letters)
	case r < 62: // LLLN e.g. vox7
		b[0] = pickByte(rng, letters)
		b[1] = pickByte(rng, letters)
		b[2] = pickByte(rng, letters)
		b[3] = pickByte(rng, digits)
	case r < 74: // NLLL e.g. 7vox
		b[0] = pickByte(rng, digits)
		b[1] = pickByte(rng, letters)
		b[2] = pickByte(rng, letters)
		b[3] = pickByte(rng, letters)
	case r < 88: // LNLN e.g. k4v9
		b[0] = pickByte(rng, letters)
		b[1] = pickByte(rng, digits)
		b[2] = pickByte(rng, letters)
		b[3] = pickByte(rng, digits)
	default: // LLNN e.g. vx49
		b[0] = pickByte(rng, letters)
		b[1] = pickByte(rng, letters)
		b[2] = pickByte(rng, digits)
		b[3] = pickByte(rng, digits)
	}
	return string(b[:])
}

func isValid4C(s string) bool {
	if len(s) != 4 {
		return false
	}
	hasLetter := false
	hasDigit := false
	for i := 0; i < 4; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLetter = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

// generatePattern expands custom patterns where:
//
//	c = consonant, v = vowel, l or ? = letter, n or # = digit, a or * = alphanumeric,
//	any other lowercase letter/digit/hyphen (enclosed in quotes or uppercase? No: use [x] or literal digits/hyphens,
//	OR uppercase tokens C,V,L,N,A if lowercase letters are literals).
//
// Convention:
// If the pattern uses only token characters {c,v,l,n,a,?,#,*}, treat all of them as wildcards.
// Otherwise, treat ?, #, *, C, V, L, N, A (if mixed) or wildcards specially:
// To make CLI & Telegram dead simple:
//   - If pattern is composed strictly of wildcards {c, v, l, n, a, ?, #, *}, expand every char as a wildcard.
//   - Otherwise, treat ?, #, * as wildcards (? = letter, # = digit, * = alnum) and all other chars as literals
//     (e.g., "go???" -> go + 3 letters, "??ai" -> 2 letters + ai, "k#v?" -> k + digit + v + letter).
func generatePattern(rng *rand.Rand, pat, tld string, count int, clean bool) ([]string, error) {
	if len(pat) == 0 || len(pat) > 63 {
		return nil, fmt.Errorf("invalid pattern length: %d", len(pat))
	}

	letters := allLetters
	digits := allDigits
	if clean {
		letters = cleanLetters
		digits = cleanDigits
	}

	allTokens := true
	for i := 0; i < len(pat); i++ {
		switch pat[i] {
		case 'c', 'v', 'l', 'n', 'a', '?', '#', '*':
		default:
			allTokens = false
		}
	}

	results := make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	maxAttempts := count * 25
	if maxAttempts < 10000 {
		maxAttempts = 10000
	}

	buf := make([]byte, len(pat))
	for attempts := 0; len(results) < count && attempts < maxAttempts; attempts++ {
		for i := 0; i < len(pat); i++ {
			ch := pat[i]
			if allTokens {
				switch ch {
				case 'c':
					buf[i] = pickByte(rng, consonants)
				case 'v':
					buf[i] = pickByte(rng, vowels)
				case 'l', '?':
					buf[i] = pickByte(rng, letters)
				case 'n', '#':
					buf[i] = pickByte(rng, digits)
				case 'a', '*':
					if rng.IntN(len(letters)+len(digits)) < len(letters) {
						buf[i] = pickByte(rng, letters)
					} else {
						buf[i] = pickByte(rng, digits)
					}
				}
			} else {
				switch ch {
				case '?':
					buf[i] = pickByte(rng, letters)
				case '#':
					buf[i] = pickByte(rng, digits)
				case '*':
					buf[i] = pickByte(rng, allAlnum)
				default:
					if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' {
						buf[i] = ch
					} else {
						return nil, fmt.Errorf("invalid character %q in pattern %q", ch, pat)
					}
				}
			}
		}

		label := string(buf)
		if label[0] == '-' || label[len(label)-1] == '-' {
			continue
		}
		if _, exists := seen[label]; exists {
			continue
		}
		seen[label] = struct{}{}
		results = append(results, label+"."+tld)
	}

	return results, nil
}

// ScoreDomain rates how brandable/clean a domain label is (0–100) for ranking results.
func ScoreDomain(domain string) int {
	label := domain
	if idx := strings.IndexByte(domain, '.'); idx > 0 {
		label = domain[:idx]
	}
	if len(label) == 0 {
		return 0
	}

	score := 40
	isVowel := func(c byte) bool {
		return c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u'
	}

	// Reward smooth C/V alternation, sleek consonants, and clean structure.
	digitCount := 0
	distinct := make(map[byte]struct{}, len(label))
	for i := 0; i < len(label); i++ {
		c := label[i]
		distinct[c] = struct{}{}
		if c >= '0' && c <= '9' {
			digitCount++
		}
		if premiumChars[c] {
			score += 3
		}
		// Slightly penalize softer/less-sleek medial letters in brandables
		if i > 0 && (c == 'h' || c == 'w' || c == 'j' || c == 'f') {
			score -= 5
		}
		if i > 0 {
			prev := label[i-1]
			if isVowel(prev) != isVowel(c) && prev >= 'a' && c >= 'a' {
				score += 4
			}
			if prev == c {
				score -= 4
			}
		}
	}

	// Consonant-start pronounceables generally read cleaner as brand names
	if len(label) == 5 && !isVowel(label[0]) && label[0] >= 'a' && label[0] <= 'z' {
		score += 8
	}
	if niceEndings[label[len(label)-1]] {
		score += 6
	}
	if len(distinct) == len(label) {
		score += 5
	}

	// For 4-char domains, 1 digit + 3 letters looks much cleaner than 2+ digits.
	if len(label) == 4 && digitCount == 1 {
		score += 18
		// Letter-first 4-char like k4vx / vox7 feels strongest
		if label[0] >= 'a' && label[0] <= 'z' {
			score += 5
		}
	} else if digitCount > 1 {
		score -= (digitCount - 1) * 8
	}

	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}
	return score
}

// GenerateByLengths generates unique domains across the specified character lengths (e.g. [1], [2], [4, 5])
// and TLDs (e.g. all 24 saved TLDs).
//
// For small spaces where the total exhaustive count <= maxExhaustive (e.g. len=1 across 24 TLDs = 864,
// len=2 across 24 TLDs = 31,104), it enumerates EVERY combination exhaustively (0-9 and a-z) and sets exhaustive=true.
// For larger spaces (e.g. len=3, 4, 5, or 4-5), it samples up to sampleCount unique domains evenly
// distributed across the requested lengths and TLDs.
func GenerateByLengths(lengths []int, tlds []string, sampleCount int, maxExhaustive int, seed uint64) (domains []string, exhaustive bool, err error) {
	if len(lengths) == 0 {
		return nil, false, fmt.Errorf("at least one length is required")
	}
	if len(tlds) == 0 {
		return nil, false, fmt.Errorf("at least one TLD is required")
	}
	if sampleCount <= 0 {
		sampleCount = 10000
	}
	if maxExhaustive <= 0 {
		maxExhaustive = 35000
	}

	// Normalize & deduplicate lengths and TLDs.
	cleanTLDs := make([]string, 0, len(tlds))
	seenTLD := make(map[string]struct{}, len(tlds))
	for _, t := range tlds {
		nt := NormalizeTLD(t)
		if _, ok := seenTLD[nt]; !ok {
			seenTLD[nt] = struct{}{}
			cleanTLDs = append(cleanTLDs, nt)
		}
	}

	cleanLens := make([]int, 0, len(lengths))
	seenLen := make(map[int]struct{}, len(lengths))
	for _, l := range lengths {
		if l < 1 || l > 15 {
			return nil, false, fmt.Errorf("length %d out of range (1-15)", l)
		}
		if _, ok := seenLen[l]; !ok {
			seenLen[l] = struct{}{}
			cleanLens = append(cleanLens, l)
		}
	}

	// Compute exact exhaustive space size (capped to avoid overflow).
	const capOverflow = 1_000_000_000
	totalSpace := 0
	for _, l := range cleanLens {
		combos := 1
		for i := 0; i < l; i++ {
			combos *= len(allAlnum) // 36 (a-z + 0-9)
			if combos > capOverflow {
				combos = capOverflow
				break
			}
		}
		if combos >= capOverflow || totalSpace+combos*len(cleanTLDs) > capOverflow {
			totalSpace = capOverflow
			break
		}
		totalSpace += combos * len(cleanTLDs)
	}

	// Exhaustive mode for small spaces (e.g., /scan 1 = 864, /scan 2 = 31,104, /scan 1-2 = 31,968).
	if totalSpace <= maxExhaustive {
		out := make([]string, 0, totalSpace)
		for _, l := range cleanLens {
			labels := enumerateAlnum(l)
			for _, lbl := range labels {
				for _, tld := range cleanTLDs {
					out = append(out, lbl+"."+tld)
				}
			}
		}
		return out, true, nil
	}

	// Sampled mode for larger spaces (e.g. /scan 3, /scan 4, /scan 5, /scan 4-5).
	var rng *rand.Rand
	if seed != 0 {
		rng = rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	} else {
		rng = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	}

	out := make([]string, 0, sampleCount)
	seen := make(map[string]struct{}, sampleCount)
	maxAttempts := sampleCount * 20
	if maxAttempts < 20000 {
		maxAttempts = 20000
	}

	for attempts := 0; len(out) < sampleCount && attempts < maxAttempts; attempts++ {
		l := cleanLens[attempts%len(cleanLens)]
		tld := cleanTLDs[rng.IntN(len(cleanTLDs))]

		var lbl string
		switch l {
		case 1, 2:
			lbl = randomAlnum(rng, l)
		case 3:
			// Mix of 3-letter and 3-char alphanumeric
			if rng.IntN(100) < 55 {
				lbl = randomLetters(rng, 3)
			} else {
				lbl = randomAlnum(rng, 3)
			}
		case 4:
			// Mix of clean 4-char alphanumeric and 4-letter (great across non-.com TLDs too!)
			if tld != "com" && rng.IntN(100) < 50 {
				lbl = gen4L(rng)
			} else {
				lbl = gen4C(rng, true)
			}
		case 5:
			// Pronounceable 5-letter (highest value) with occasional 5-char alnum
			if rng.IntN(100) < 85 {
				lbl = gen5L(rng, true)
			} else {
				lbl = randomAlnum(rng, 5)
			}
		default:
			lbl = randomAlnum(rng, l)
		}

		dom := lbl + "." + tld
		if _, ok := seen[dom]; ok {
			continue
		}
		seen[dom] = struct{}{}
		out = append(out, dom)
	}

	return out, false, nil
}

func enumerateAlnum(length int) []string {
	if length <= 0 {
		return nil
	}
	if length == 1 {
		out := make([]string, len(allAlnum))
		for i, c := range allAlnum {
			out[i] = string(c)
		}
		return out
	}
	sub := enumerateAlnum(length - 1)
	out := make([]string, 0, len(allAlnum)*len(sub))
	for _, c := range allAlnum {
		prefix := string(c)
		for _, s := range sub {
			out = append(out, prefix+s)
		}
	}
	return out
}

func randomAlnum(rng *rand.Rand, length int) string {
	b := make([]byte, length)
	for i := 0; i < length; i++ {
		b[i] = allAlnum[rng.IntN(len(allAlnum))]
	}
	return string(b)
}

func randomLetters(rng *rand.Rand, length int) string {
	b := make([]byte, length)
	for i := 0; i < length; i++ {
		b[i] = allLetters[rng.IntN(len(allLetters))]
	}
	return string(b)
}

func gen4L(rng *rand.Rand) string {
	var b [4]byte
	if rng.IntN(2) == 0 { // CVCV (e.g. kava, zomi)
		b[0] = pickByte(rng, consonants)
		b[1] = pickByte(rng, vowels)
		b[2] = pickByte(rng, consonants)
		b[3] = pickByte(rng, vowels)
	} else { // CVCC / VCVC
		b[0] = pickByte(rng, consonants)
		b[1] = pickByte(rng, vowels)
		b[2] = pickByte(rng, consonants)
		b[3] = pickByte(rng, endConsonant)
	}
	return string(b[:])
}
