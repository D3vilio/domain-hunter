package telegram

import (
	"reflect"
	"testing"
	"time"
)

func TestParseLengthSpec(t *testing.T) {
	got, err := parseLengthSpec("1")
	if err != nil || !reflect.DeepEqual(got, []int{1}) {
		t.Fatalf("parseLengthSpec(1) = %v, %v", got, err)
	}
	got, err = parseLengthSpec("2")
	if err != nil || !reflect.DeepEqual(got, []int{2}) {
		t.Fatalf("parseLengthSpec(2) = %v, %v", got, err)
	}
	got, err = parseLengthSpec("4-5")
	if err != nil || !reflect.DeepEqual(got, []int{4, 5}) {
		t.Fatalf("parseLengthSpec(4-5) = %v, %v", got, err)
	}
	got, err = parseLengthSpec("5-3")
	if err != nil || !reflect.DeepEqual(got, []int{3, 4, 5}) {
		t.Fatalf("parseLengthSpec(5-3) = %v, %v", got, err)
	}
	if _, err := parseLengthSpec("0"); err == nil {
		t.Fatal("expected error for length 0")
	}
	if _, err := parseLengthSpec("abc"); err == nil {
		t.Fatal("expected error for non-numeric spec")
	}
}

func TestCleanTokens(t *testing.T) {
	in := []string{"\xef\xbb\xbfhttps://www.Hello.cool/", "HELLO.COM, test.pro", "#comment", "hello.com", "brand"}
	got := cleanTokens(in, 100)
	want := []string{"hello.cool", "hello.com", "test.pro", "brand"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cleanTokens = %v, want %v", got, want)
	}
}

func TestMakeCleanFilename(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 56, 30, 0, time.UTC)
	got := makeCleanFilename("scan_2__all_24_tlds", now)
	if got != "scan_2_all_24_tlds_125630.txt" {
		t.Fatalf("unexpected filename: %q", got)
	}
}

func TestTruncateTelegramText(t *testing.T) {
	short := "hello"
	if truncateTelegramText(short) != short {
		t.Fatal("short text should not be truncated")
	}
	var long string
	for i := 0; i < 500; i++ {
		long += "domain1234.com\n"
	}
	out := truncateTelegramText(long)
	if len(out) > maxTelegramChars+10 {
		t.Fatalf("truncated text still too long: %d", len(out))
	}
}

func TestParseCustomTLDs(t *testing.T) {
	valid, invalid := parseCustomTLDs([]string{".com, .XYZ", "ai", ".com", "dev;", "a", "bad..tld"})
	wantValid := []string{"com", "xyz", "ai", "dev"}
	if !reflect.DeepEqual(valid, wantValid) {
		t.Fatalf("valid = %v, want %v", valid, wantValid)
	}
	if len(invalid) != 2 {
		t.Fatalf("expected 2 invalid entries, got %v", invalid)
	}
}
