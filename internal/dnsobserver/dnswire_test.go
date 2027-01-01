package dnsobserver

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestParseDNSResponseWithCNAMEAAndAAAA(t *testing.T) {
	message := buildDNSResponse(t)
	parsed, err := parseDNSResponse(message)
	if err != nil {
		t.Fatalf("parseDNSResponse: %v", err)
	}
	if parsed.QueryName != "www.example.com" {
		t.Fatalf("query name = %q", parsed.QueryName)
	}
	if parsed.QueryType != dnsTypeA {
		t.Fatalf("query type = %d", parsed.QueryType)
	}
	if !parsed.RecursionAvailable {
		t.Fatal("expected RA flag in recursive response")
	}
	if parsed.TTL != 120 {
		t.Fatalf("TTL = %d, want 120", parsed.TTL)
	}
	if len(parsed.CNAMEs) != 1 || parsed.CNAMEs[0] != "edge.example.net" {
		t.Fatalf("CNAMEs = %#v", parsed.CNAMEs)
	}
	if len(parsed.AnswerIPs) != 2 {
		t.Fatalf("answer IPs = %#v", parsed.AnswerIPs)
	}
	if parsed.AnswerIPs[0] != "203.0.113.10" || parsed.AnswerIPs[1] != "2001:db8::10" {
		t.Fatalf("answer IPs = %#v", parsed.AnswerIPs)
	}
}

func TestParseDNSResponseExposesRPZNXDomainSignal(t *testing.T) {
	message := buildNXDomainResponse("ads.example", false)
	parsed, err := parseDNSResponse(message)
	if err != nil {
		t.Fatalf("parseDNSResponse: %v", err)
	}
	if parsed.QueryName != "ads.example" || parsed.ResponseCode != 3 {
		t.Fatalf("parsed response = %#v", parsed)
	}
	if parsed.RecursionAvailable {
		t.Fatal("RPZ signal must preserve an unset RA flag")
	}
	if len(parsed.AnswerIPs) != 0 {
		t.Fatalf("NXDOMAIN answer IPs = %#v", parsed.AnswerIPs)
	}
}

func TestParseDNSResponseIndexesHTTPSAddressHints(t *testing.T) {
	message := buildHTTPSHintResponse("modern.example", []string{
		"203.0.113.20", "203.0.113.21", "2001:db8::20",
	})
	parsed, err := parseDNSResponse(message)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.QueryName != "modern.example" || parsed.QueryType != dnsTypeHTTPS {
		t.Fatalf("unexpected HTTPS question: %#v", parsed)
	}
	if parsed.TTL != 90 {
		t.Fatalf("TTL = %d, want 90", parsed.TTL)
	}
	want := []string{"203.0.113.20", "203.0.113.21", "2001:db8::20"}
	if len(parsed.AnswerIPs) != len(want) {
		t.Fatalf("address hints = %#v", parsed.AnswerIPs)
	}
	for index := range want {
		if parsed.AnswerIPs[index] != want[index] {
			t.Fatalf("address hints = %#v, want %#v", parsed.AnswerIPs, want)
		}
	}
}

func buildDNSResponse(t *testing.T) []byte {
	t.Helper()
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], 0x1234)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 3)

	questionName := encodeDNSName("www.example.com")
	message = append(message, questionName...)
	message = appendUint16(message, dnsTypeA)
	message = appendUint16(message, 1)

	// CNAME: www.example.com -> edge.example.net
	message = append(message, 0xc0, 0x0c)
	message = appendUint16(message, dnsTypeCNAME)
	message = appendUint16(message, 1)
	message = appendUint32(message, 300)
	cname := encodeDNSName("edge.example.net")
	message = appendUint16(message, uint16(len(cname)))
	message = append(message, cname...)

	// A for edge.example.net.
	message = append(message, encodeDNSName("edge.example.net")...)
	message = appendUint16(message, dnsTypeA)
	message = appendUint16(message, 1)
	message = appendUint32(message, 120)
	message = appendUint16(message, 4)
	message = append(message, net.ParseIP("203.0.113.10").To4()...)

	// AAAA for edge.example.net.
	message = append(message, encodeDNSName("edge.example.net")...)
	message = appendUint16(message, dnsTypeAAAA)
	message = appendUint16(message, 1)
	message = appendUint32(message, 180)
	message = appendUint16(message, 16)
	message = append(message, net.ParseIP("2001:db8::10").To16()...)
	return message
}

func buildNXDomainResponse(name string, recursionAvailable bool) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], 0x1234)
	flags := uint16(0x8103)
	if recursionAvailable {
		flags |= 0x0080
	}
	binary.BigEndian.PutUint16(message[2:4], flags)
	binary.BigEndian.PutUint16(message[4:6], 1)
	message = append(message, encodeDNSName(name)...)
	message = appendUint16(message, dnsTypeA)
	message = appendUint16(message, 1)
	return message
}

func buildHTTPSHintResponse(name string, addresses []string) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], 0x2345)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 1)
	message = append(message, encodeDNSName(name)...)
	message = appendUint16(message, dnsTypeHTTPS)
	message = appendUint16(message, 1)

	rdata := appendUint16(nil, 1) // SvcPriority
	rdata = append(rdata, 0)      // TargetName "."
	var ipv4, ipv6 []byte
	for _, value := range addresses {
		ip := net.ParseIP(value)
		if parsed := ip.To4(); parsed != nil {
			ipv4 = append(ipv4, parsed...)
		} else if parsed := ip.To16(); parsed != nil {
			ipv6 = append(ipv6, parsed...)
		}
	}
	if len(ipv4) > 0 {
		rdata = appendUint16(rdata, svcParamIPv4)
		rdata = appendUint16(rdata, uint16(len(ipv4)))
		rdata = append(rdata, ipv4...)
	}
	if len(ipv6) > 0 {
		rdata = appendUint16(rdata, svcParamIPv6)
		rdata = appendUint16(rdata, uint16(len(ipv6)))
		rdata = append(rdata, ipv6...)
	}
	message = append(message, 0xc0, 0x0c)
	message = appendUint16(message, dnsTypeHTTPS)
	message = appendUint16(message, 1)
	message = appendUint32(message, 90)
	message = appendUint16(message, uint16(len(rdata)))
	return append(message, rdata...)
}

func encodeDNSName(name string) []byte {
	result := make([]byte, 0, len(name)+2)
	start := 0
	for index := 0; index <= len(name); index++ {
		if index != len(name) && name[index] != '.' {
			continue
		}
		label := name[start:index]
		result = append(result, byte(len(label)))
		result = append(result, label...)
		start = index + 1
	}
	return append(result, 0)
}

func appendUint16(dst []byte, value uint16) []byte {
	var encoded [2]byte
	binary.BigEndian.PutUint16(encoded[:], value)
	return append(dst, encoded[:]...)
}

func appendUint32(dst []byte, value uint32) []byte {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	return append(dst, encoded[:]...)
}
