package rdap

import (
	"context"
	"testing"
)

func TestParseRDAPJSON(t *testing.T) {
	sample := []byte(`{
		"ldhName": "EXAMPLE.COM",
		"status": ["client transfer prohibited", "pending delete"],
		"events": [
			{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
			{"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"}
		]
	}`)

	info := ParseRDAPJSON("example.com", sample)
	if info.Status != StatusTaken {
		t.Fatalf("expected StatusTaken, got %v", info.Status)
	}
	if info.ExpiresAt != "2027-08-13T04:00:00Z" {
		t.Fatalf("unexpected ExpiresAt: %q", info.ExpiresAt)
	}
	if len(info.EPPStatus) != 2 || info.EPPStatus[1] != "pending delete" {
		t.Fatalf("unexpected EPPStatus: %v", info.EPPStatus)
	}
}

func TestAllowedTLDsExact24(t *testing.T) {
	expected := []string{
		"llc", "asia", "bet", "blue", "casa", "club", "com", "fyi",
		"gratis", "gripe", "irish", "kim", "lighting", "one", "org",
		"pet", "pink", "red", "rip", "sarl", "uno", "vip", "pro", "net",
	}
	if len(AllowedTLDs) != len(expected) {
		t.Fatalf("expected %d AllowedTLDs, got %d", len(expected), len(AllowedTLDs))
	}
	for _, tld := range expected {
		if !IsAllowedTLD(tld) || !IsAllowedTLD("."+tld) {
			t.Fatalf("expected .%s to be allowed", tld)
		}
	}
	for _, blocked := range []string{"io", "ai", "xyz", "dev", "co", "gg"} {
		if IsAllowedTLD(blocked) {
			t.Fatalf("expected .%s to be rejected", blocked)
		}
	}

	v := New(DefaultConfig())
	info := v.Check(context.Background(), "hello.xyz")
	if info.Status != StatusUnknown {
		t.Fatalf("expected StatusUnknown for disallowed TLD, got %v", info.Status)
	}
}

func TestIsValidLabel(t *testing.T) {
	for _, valid := range []string{"hello", "k4vx", "my-brand", "a"} {
		if !IsValidLabel(valid) {
			t.Fatalf("expected %q to be valid", valid)
		}
	}
	for _, invalid := range []string{"", "-abc", "abc-", "hello.com", "bad_name", "a b"} {
		if IsValidLabel(invalid) {
			t.Fatalf("expected %q to be invalid", invalid)
		}
	}
}
