package scanner

import (
	"testing"

	"github.com/D3vilio/domain-hunter/internal/rdap"
)

func TestSelectDiverseCandidates(t *testing.T) {
	// 20 identical-score candidates from Identity Digital followed by 5 from other registries.
	var cands []Candidate
	for _, tld := range []string{"asia", "bet", "blue", "fyi", "gratis", "gripe", "irish", "kim", "lighting", "llc", "pet", "pink", "pro", "red", "rip", "sarl"} {
		cands = append(cands, Candidate{Domain: "ak." + tld, Score: 61})
	}
	cands = append(cands,
		Candidate{Domain: "ak.casa", Score: 61},
		Candidate{Domain: "ak.club", Score: 61},
		Candidate{Domain: "ak.one", Score: 61},
		Candidate{Domain: "ak.uno", Score: 61},
		Candidate{Domain: "ak.vip", Score: 61},
	)

	picked := selectDiverseCandidates(cands, 6)
	if len(picked) != 6 {
		t.Fatalf("expected 6 picked, got %d", len(picked))
	}

	hosts := make(map[string]bool)
	for _, c := range picked {
		tld := c.Domain[3:]
		hosts[rdap.RegistryHostForTLD(tld)] = true
	}
	if len(hosts) < 5 {
		t.Fatalf("expected at least 5 distinct registry hosts in top 6 picks, got %d (%v)", len(hosts), hosts)
	}
}
