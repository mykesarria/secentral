package dnsobserver

import (
	"net"
	"testing"
	"time"
)

func TestParseDnstapClientResponse(t *testing.T) {
	observedAt := time.Unix(1_725_000_000, 123_000_000).UTC()
	message := make([]byte, 0)
	message = appendProtoVarint(message, 1, clientResponseType)
	message = appendProtoVarint(message, 2, 1) // INET
	message = appendProtoVarint(message, 3, 1) // UDP
	message = appendProtoBytes(message, 4, net.ParseIP("192.168.1.20").To4())
	message = appendProtoVarint(message, 12, uint64(observedAt.Unix()))
	message = appendProtoFixed32(message, 13, uint32(observedAt.Nanosecond()))
	message = appendProtoBytes(message, 14, buildDNSResponse(t))

	envelope := appendProtoBytes(nil, 14, message)
	observation, accepted, err := parseDnstapFrame(envelope)
	if err != nil {
		t.Fatalf("parseDnstapFrame: %v", err)
	}
	if !accepted {
		t.Fatal("CLIENT_RESPONSE was not accepted")
	}
	if observation.ClientIP != "192.168.1.20" {
		t.Fatalf("client IP = %q", observation.ClientIP)
	}
	if observation.QueryName != "www.example.com" {
		t.Fatalf("query name = %q", observation.QueryName)
	}
	if observation.Transport != "udp" {
		t.Fatalf("transport = %q", observation.Transport)
	}
	if !observation.ObservedAt.Equal(observedAt) {
		t.Fatalf("observed at = %v, want %v", observation.ObservedAt, observedAt)
	}
	if got := observation.ExpiresAt.Sub(observation.ObservedAt); got != 120*time.Second {
		t.Fatalf("expiry duration = %v", got)
	}
}

func TestParseDnstapAcceptsBlockedNXDomainWithoutAddressAnswer(t *testing.T) {
	observedAt := time.Unix(1_725_000_000, 0).UTC()
	message := make([]byte, 0)
	message = appendProtoVarint(message, 1, clientResponseType)
	message = appendProtoVarint(message, 2, 1)
	message = appendProtoVarint(message, 3, 1)
	message = appendProtoBytes(message, 4, net.ParseIP("192.168.1.20").To4())
	message = appendProtoVarint(message, 12, uint64(observedAt.Unix()))
	message = appendProtoBytes(message, 14, buildNXDomainResponse("ads.google.com", false))

	observation, accepted, err := parseDnstapFrame(appendProtoBytes(nil, 14, message))
	if err != nil {
		t.Fatalf("parseDnstapFrame: %v", err)
	}
	if !accepted {
		t.Fatal("RPZ NXDOMAIN response was discarded")
	}
	if !observation.Blocked || observation.Action != "rpz-nxdomain" {
		t.Fatalf("block classification = %#v", observation)
	}
	if observation.QueryName != "ads.google.com" || len(observation.AnswerIPs) != 0 {
		t.Fatalf("observation = %#v", observation)
	}
}

func TestParseDnstapDoesNotClassifyUpstreamNXDomainAsBlocked(t *testing.T) {
	message := make([]byte, 0)
	message = appendProtoVarint(message, 1, clientResponseType)
	message = appendProtoVarint(message, 2, 1)
	message = appendProtoBytes(message, 4, net.ParseIP("127.0.0.1").To4())
	message = appendProtoBytes(message, 14, buildNXDomainResponse("does-not-exist.example", true))

	observation, accepted, err := parseDnstapFrame(appendProtoBytes(nil, 14, message))
	if err != nil || !accepted {
		t.Fatalf("accepted = %v, err = %v", accepted, err)
	}
	if observation.Blocked || observation.Action != "allowed" {
		t.Fatalf("upstream NXDOMAIN classification = %#v", observation)
	}
}

func appendProtoVarint(dst []byte, field int, value uint64) []byte {
	dst = appendVarint(dst, uint64(field<<3))
	return appendVarint(dst, value)
}

func appendProtoBytes(dst []byte, field int, value []byte) []byte {
	dst = appendVarint(dst, uint64(field<<3|2))
	dst = appendVarint(dst, uint64(len(value)))
	return append(dst, value...)
}

func appendProtoFixed32(dst []byte, field int, value uint32) []byte {
	dst = appendVarint(dst, uint64(field<<3|5))
	return append(dst, byte(value), byte(value>>8), byte(value>>16), byte(value>>24))
}

func appendVarint(dst []byte, value uint64) []byte {
	for value >= 0x80 {
		dst = append(dst, byte(value)|0x80)
		value >>= 7
	}
	return append(dst, byte(value))
}
