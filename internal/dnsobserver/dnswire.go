package dnsobserver

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

const (
	dnsTypeA     = 1
	dnsTypeCNAME = 5
	dnsTypeAAAA  = 28
	dnsTypeSVCB  = 64
	dnsTypeHTTPS = 65
	svcParamIPv4 = 4
	svcParamIPv6 = 6
)

type parsedDNSResponse struct {
	QueryName          string
	QueryType          uint16
	ResponseCode       uint8
	RecursionAvailable bool
	AnswerIPs          []string
	CNAMEs             []string
	TTL                uint32
}

func parseDNSResponse(message []byte) (parsedDNSResponse, error) {
	var result parsedDNSResponse
	if len(message) < 12 {
		return result, fmt.Errorf("DNS message shorter than header")
	}
	flags := binary.BigEndian.Uint16(message[2:4])
	questionCount := int(binary.BigEndian.Uint16(message[4:6]))
	answerCount := int(binary.BigEndian.Uint16(message[6:8]))
	result.ResponseCode = uint8(flags & 0x000f)
	result.RecursionAvailable = flags&0x0080 != 0

	offset := 12
	for question := 0; question < questionCount; question++ {
		name, next, err := decodeDNSName(message, offset, 0)
		if err != nil {
			return result, err
		}
		offset = next
		if offset+4 > len(message) {
			return result, fmt.Errorf("truncated DNS question")
		}
		qtype := binary.BigEndian.Uint16(message[offset : offset+2])
		offset += 4
		if question == 0 {
			result.QueryName = normalizeDomain(name)
			result.QueryType = qtype
		}
	}

	seenIPs := make(map[string]struct{})
	seenCNAMEs := make(map[string]struct{})
	for answer := 0; answer < answerCount; answer++ {
		_, next, err := decodeDNSName(message, offset, 0)
		if err != nil {
			return result, err
		}
		offset = next
		if offset+10 > len(message) {
			return result, fmt.Errorf("truncated DNS answer header")
		}
		rtype := binary.BigEndian.Uint16(message[offset : offset+2])
		ttl := binary.BigEndian.Uint32(message[offset+4 : offset+8])
		rdataLength := int(binary.BigEndian.Uint16(message[offset+8 : offset+10]))
		rdataOffset := offset + 10
		if rdataOffset+rdataLength > len(message) {
			return result, fmt.Errorf("truncated DNS answer data")
		}

		switch rtype {
		case dnsTypeA:
			if rdataLength == net.IPv4len {
				ip := net.IP(message[rdataOffset : rdataOffset+rdataLength]).String()
				if _, exists := seenIPs[ip]; !exists {
					seenIPs[ip] = struct{}{}
					result.AnswerIPs = append(result.AnswerIPs, ip)
				}
				result.TTL = minimumTTL(result.TTL, ttl)
			}
		case dnsTypeAAAA:
			if rdataLength == net.IPv6len {
				ip := net.IP(message[rdataOffset : rdataOffset+rdataLength]).String()
				if _, exists := seenIPs[ip]; !exists {
					seenIPs[ip] = struct{}{}
					result.AnswerIPs = append(result.AnswerIPs, ip)
				}
				result.TTL = minimumTTL(result.TTL, ttl)
			}
		case dnsTypeCNAME:
			name, _, nameErr := decodeDNSName(message, rdataOffset, 0)
			if nameErr == nil {
				name = normalizeDomain(name)
				if name != "" {
					if _, exists := seenCNAMEs[name]; !exists {
						seenCNAMEs[name] = struct{}{}
						result.CNAMEs = append(result.CNAMEs, name)
					}
					result.TTL = minimumTTL(result.TTL, ttl)
				}
			}
		case dnsTypeSVCB, dnsTypeHTTPS:
			// Modern clients can connect directly to the ipv4hint/ipv6hint
			// addresses carried by SVCB/HTTPS answers. Index those addresses so
			// the resulting flow retains the same high-confidence dnstap source
			// instead of falling back to the global Unbound cache.
			hints := parseSVCBAddressHints(message, rdataOffset, rdataLength)
			for _, ip := range hints {
				if _, exists := seenIPs[ip]; exists {
					continue
				}
				seenIPs[ip] = struct{}{}
				result.AnswerIPs = append(result.AnswerIPs, ip)
			}
			if len(hints) > 0 {
				result.TTL = minimumTTL(result.TTL, ttl)
			}
		}
		offset = rdataOffset + rdataLength
	}
	return result, nil
}

func parseSVCBAddressHints(message []byte, offset, length int) []string {
	end := offset + length
	if offset < 0 || length < 3 || end > len(message) {
		return nil
	}
	// RDATA starts with SvcPriority followed by a possibly compressed
	// TargetName. SvcParams then use key, length, value tuples.
	_, position, err := decodeDNSName(message, offset+2, 0)
	if err != nil || position < offset+3 || position > end {
		return nil
	}
	result := make([]string, 0, 4)
	seen := make(map[string]struct{})
	for position+4 <= end {
		key := binary.BigEndian.Uint16(message[position : position+2])
		valueLength := int(binary.BigEndian.Uint16(message[position+2 : position+4]))
		position += 4
		if position+valueLength > end {
			return result
		}
		value := message[position : position+valueLength]
		position += valueLength
		var width int
		switch key {
		case svcParamIPv4:
			width = net.IPv4len
		case svcParamIPv6:
			width = net.IPv6len
		default:
			continue
		}
		if len(value) == 0 || len(value)%width != 0 {
			continue
		}
		for start := 0; start < len(value); start += width {
			ip := net.IP(value[start : start+width]).String()
			if ip == "<nil>" {
				continue
			}
			if _, exists := seen[ip]; exists {
				continue
			}
			seen[ip] = struct{}{}
			result = append(result, ip)
		}
	}
	return result
}

func minimumTTL(current, candidate uint32) uint32 {
	if candidate == 0 {
		return current
	}
	if current == 0 || candidate < current {
		return candidate
	}
	return current
}

func decodeDNSName(message []byte, offset int, depth int) (string, int, error) {
	if depth > 32 {
		return "", offset, fmt.Errorf("DNS compression pointer loop")
	}
	if offset < 0 || offset >= len(message) {
		return "", offset, fmt.Errorf("DNS name offset out of range")
	}

	labels := make([]string, 0, 4)
	position := offset
	nextOffset := -1
	for {
		if position >= len(message) {
			return "", offset, fmt.Errorf("truncated DNS name")
		}
		length := int(message[position])
		if length == 0 {
			position++
			if nextOffset < 0 {
				nextOffset = position
			}
			break
		}
		if length&0xc0 == 0xc0 {
			if position+1 >= len(message) {
				return "", offset, fmt.Errorf("truncated DNS compression pointer")
			}
			pointer := int(binary.BigEndian.Uint16(message[position:position+2]) & 0x3fff)
			pointedName, _, err := decodeDNSName(message, pointer, depth+1)
			if err != nil {
				return "", offset, err
			}
			if pointedName != "" {
				labels = append(labels, pointedName)
			}
			if nextOffset < 0 {
				nextOffset = position + 2
			}
			break
		}
		if length&0xc0 != 0 || length > 63 {
			return "", offset, fmt.Errorf("invalid DNS label length")
		}
		position++
		if position+length > len(message) {
			return "", offset, fmt.Errorf("truncated DNS label")
		}
		labels = append(labels, string(message[position:position+length]))
		position += length
	}
	return strings.Join(labels, "."), nextOffset, nil
}
