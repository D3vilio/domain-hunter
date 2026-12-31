package dnsfast

import (
	"encoding/binary"
	"testing"
)

func TestBuildAndParseDNS(t *testing.T) {
	pkt, err := BuildNSQuery(0x1234, "kavel.com")
	if err != nil {
		t.Fatalf("BuildNSQuery error: %v", err)
	}
	// Flip QR bit to simulate an NXDOMAIN (RCODE=3) response echoing the same question.
	resp := make([]byte, len(pkt))
	copy(resp, pkt)
	resp[2] |= 0x80 // QR=1
	resp[3] = 0x83  // RA=1, RCODE=3 (NXDOMAIN)

	id, rcode, qname, ok := ParseResponse(resp)
	if !ok {
		t.Fatal("ParseResponse returned ok=false")
	}
	if id != 0x1234 {
		t.Fatalf("expected id 0x1234, got 0x%x", id)
	}
	if rcode != 3 {
		t.Fatalf("expected rcode 3, got %d", rcode)
	}
	if qname != "kavel.com" {
		t.Fatalf("expected qname kavel.com, got %q", qname)
	}

	// Verify QTYPE=NS (2) and QCLASS=IN (1) at tail of query
	qtype := binary.BigEndian.Uint16(pkt[len(pkt)-4 : len(pkt)-2])
	qclass := binary.BigEndian.Uint16(pkt[len(pkt)-2:])
	if qtype != 2 || qclass != 1 {
		t.Fatalf("expected QTYPE=2 QCLASS=1, got %d %d", qtype, qclass)
	}
}
