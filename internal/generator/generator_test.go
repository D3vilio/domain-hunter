package generator

import (
	"strings"
	"testing"
)

func TestGenerate5L(t *testing.T) {
	domains, err := Generate(Options{
		Mode:  Mode5L,
		TLD:   "com",
		Count: 500,
		Clean: true,
		Seed:  42,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if len(domains) != 500 {
		t.Fatalf("expected 500 domains, got %d", len(domains))
	}
	seen := make(map[string]bool)
	for _, d := range domains {
		if seen[d] {
			t.Fatalf("duplicate domain: %s", d)
		}
		seen[d] = true
		if !strings.HasSuffix(d, ".com") {
			t.Fatalf("expected .com suffix, got %s", d)
		}
		label := strings.TrimSuffix(d, ".com")
		if len(label) != 5 {
			t.Fatalf("expected 5-letter label, got %q", label)
		}
		if !isPronounceable5L(label, true) {
			t.Fatalf("label %q failed pronounceability check", label)
		}
	}
}

func TestGenerate4CClean(t *testing.T) {
	domains, err := Generate(Options{
		Mode:  Mode4C,
		TLD:   "com",
		Count: 500,
		Clean: true,
		Seed:  99,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if len(domains) != 500 {
		t.Fatalf("expected 500 domains, got %d", len(domains))
	}
	for _, d := range domains {
		label := strings.TrimSuffix(d, ".com")
		if len(label) != 4 {
			t.Fatalf("expected 4-char label, got %q", label)
		}
		if !isValid4C(label) {
			t.Fatalf("label %q is not mixed letters+digits", label)
		}
		if strings.ContainsAny(label, "01ilo") {
			t.Fatalf("clean 4c label %q contains ambiguous char", label)
		}
	}
}

func TestGeneratePattern(t *testing.T) {
	domains, err := Generate(Options{
		Mode:    ModePattern,
		Pattern: "go???.dev",
		Count:   50,
		Clean:   true,
		Seed:    7,
	})
	if err != nil {
		t.Fatalf("Generate pattern failed: %v", err)
	}
	if len(domains) != 50 {
		t.Fatalf("expected 50 domains, got %d", len(domains))
	}
	for _, d := range domains {
		if !strings.HasPrefix(d, "go") || !strings.HasSuffix(d, ".dev") {
			t.Fatalf("unexpected domain for go???.dev: %s", d)
		}
		if len(strings.TrimSuffix(d, ".dev")) != 5 {
			t.Fatalf("unexpected label length: %s", d)
		}
	}
}

func TestScoreDomain(t *testing.T) {
	good := ScoreDomain("kavel.com")
	clunky := ScoreDomain("k492.com")
	if good <= clunky {
		t.Fatalf("expected pronounceable 5L (%d) to outscore multi-digit 4C (%d)", good, clunky)
	}
}

func TestGenerateByLengths(t *testing.T) {
	tlds := []string{
		"com", "net", "org", "pro", "asia", "bet", "blue", "casa",
		"club", "fyi", "gratis", "gripe", "irish", "kim", "lighting",
		"llc", "one", "pet", "pink", "red", "rip", "sarl", "uno", "vip",
	}

	// /scan 1 -> 36 * 24 = 864 exhaustive
	d1, ex1, err := GenerateByLengths([]int{1}, tlds, 10000, 35000, 1)
	if err != nil {
		t.Fatalf("len=1 error: %v", err)
	}
	if !ex1 || len(d1) != 36*24 {
		t.Fatalf("expected exhaustive 864 domains for len=1, got exhaustive=%v len=%d", ex1, len(d1))
	}

	// /scan 2 -> 36*36*24 = 31,104 exhaustive
	d2, ex2, err := GenerateByLengths([]int{2}, tlds, 10000, 35000, 1)
	if err != nil {
		t.Fatalf("len=2 error: %v", err)
	}
	if !ex2 || len(d2) != 36*36*24 {
		t.Fatalf("expected exhaustive 31104 domains for len=2, got exhaustive=%v len=%d", ex2, len(d2))
	}

	// /scan 4-5 -> sampled, strictly lengths 4 and 5
	d45, ex45, err := GenerateByLengths([]int{4, 5}, tlds, 500, 35000, 42)
	if err != nil {
		t.Fatalf("len=4-5 error: %v", err)
	}
	if ex45 || len(d45) != 500 {
		t.Fatalf("expected sampled 500 domains for len=4-5, got exhaustive=%v len=%d", ex45, len(d45))
	}
	has4, has5 := false, false
	for _, dom := range d45 {
		lbl := dom[:strings.IndexByte(dom, '.')]
		switch len(lbl) {
		case 4:
			has4 = true
		case 5:
			has5 = true
		default:
			t.Fatalf("unexpected label length %d in %s", len(lbl), dom)
		}
	}
	if !has4 || !has5 {
		t.Fatalf("expected both 4-char and 5-char domains, got has4=%v has5=%v", has4, has5)
	}
}
