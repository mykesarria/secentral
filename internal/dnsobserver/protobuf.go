package dnsobserver

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

const clientResponseType = 6

type tapMessage struct {
	MessageType  uint64
	SocketFamily uint64
	Transport    uint64
	ClientAddr   []byte
	ResponseSec  uint64
	ResponseNSec uint32
	QuerySec     uint64
	QueryNSec    uint32
	ResponseWire []byte
}

func parseDnstapFrame(frame []byte) (Observation, bool, error) {
	messageBytes, err := findLengthDelimitedField(frame, 14)
	if err != nil {
		return Observation{}, false, fmt.Errorf("decode dnstap envelope: %w", err)
	}
	if len(messageBytes) == 0 {
		return Observation{}, false, nil
	}

	message, err := parseTapMessage(messageBytes)
	if err != nil {
		return Observation{}, false, err
	}
	if message.MessageType != clientResponseType || len(message.ResponseWire) == 0 {
		return Observation{}, false, nil
	}

	clientIP := net.IP(message.ClientAddr)
	if message.SocketFamily == 1 && len(message.ClientAddr) == net.IPv4len {
		clientIP = net.IP(message.ClientAddr).To4()
	}
	if clientIP == nil {
		return Observation{}, false, nil
	}

	parsed, err := parseDNSResponse(message.ResponseWire)
	if err != nil {
		return Observation{}, false, fmt.Errorf("decode DNS response: %w", err)
	}
	if parsed.QueryName == "" {
		return Observation{}, false, nil
	}

	observedAt := time.Unix(int64(message.ResponseSec), int64(message.ResponseNSec)).UTC()
	if message.ResponseSec == 0 {
		observedAt = time.Unix(int64(message.QuerySec), int64(message.QueryNSec)).UTC()
	}
	if observedAt.IsZero() || observedAt.Year() < 2000 {
		observedAt = time.Now().UTC()
	}
	ttl := parsed.TTL
	if ttl == 0 {
		ttl = 60
	}
	if ttl > 86400 {
		ttl = 86400
	}

	// With rpz-signal-nxdomain-ra enabled, Unbound marks only RPZ-generated
	// NXDOMAIN responses by clearing the RA bit. A legitimate upstream
	// NXDOMAIN retains RA and is therefore counted as an allowed query.
	blocked := parsed.ResponseCode == 3 && !parsed.RecursionAvailable
	action := "allowed"
	if blocked {
		action = "rpz-nxdomain"
	}

	return Observation{
		ClientIP:           clientIP.String(),
		QueryName:          parsed.QueryName,
		QueryType:          parsed.QueryType,
		AnswerIPs:          parsed.AnswerIPs,
		CNAMEs:             parsed.CNAMEs,
		ResponseCode:       parsed.ResponseCode,
		RecursionAvailable: parsed.RecursionAvailable,
		Blocked:            blocked,
		Action:             action,
		Transport:          transportName(message.Transport),
		ObservedAt:         observedAt,
		ExpiresAt:          observedAt.Add(time.Duration(ttl) * time.Second),
	}, true, nil
}

func parseTapMessage(data []byte) (tapMessage, error) {
	var result tapMessage
	for len(data) > 0 {
		field, wire, value, rest, err := consumeProtoField(data)
		if err != nil {
			return result, err
		}
		data = rest
		switch field {
		case 1:
			result.MessageType = value.varint
		case 2:
			result.SocketFamily = value.varint
		case 3:
			result.Transport = value.varint
		case 4:
			result.ClientAddr = append([]byte(nil), value.bytes...)
		case 8:
			result.QuerySec = value.varint
		case 9:
			if wire == 5 {
				result.QueryNSec = value.fixed32
			}
		case 12:
			result.ResponseSec = value.varint
		case 13:
			if wire == 5 {
				result.ResponseNSec = value.fixed32
			}
		case 14:
			result.ResponseWire = append([]byte(nil), value.bytes...)
		}
	}
	return result, nil
}

type protoValue struct {
	varint  uint64
	fixed32 uint32
	bytes   []byte
}

func findLengthDelimitedField(data []byte, wanted int) ([]byte, error) {
	for len(data) > 0 {
		field, _, value, rest, err := consumeProtoField(data)
		if err != nil {
			return nil, err
		}
		if field == wanted {
			return value.bytes, nil
		}
		data = rest
	}
	return nil, nil
}

func consumeProtoField(data []byte) (field int, wire int, value protoValue, rest []byte, err error) {
	key, consumed := consumeVarint(data)
	if consumed <= 0 {
		err = fmt.Errorf("invalid protobuf field key")
		return
	}
	data = data[consumed:]
	field = int(key >> 3)
	wire = int(key & 7)
	if field <= 0 {
		err = fmt.Errorf("invalid protobuf field number %d", field)
		return
	}

	switch wire {
	case 0:
		value.varint, consumed = consumeVarint(data)
		if consumed <= 0 {
			err = fmt.Errorf("invalid protobuf varint")
			return
		}
		rest = data[consumed:]
	case 1:
		if len(data) < 8 {
			err = fmt.Errorf("truncated protobuf fixed64")
			return
		}
		rest = data[8:]
	case 2:
		length, size := consumeVarint(data)
		if size <= 0 || length > uint64(len(data)-size) {
			err = fmt.Errorf("invalid protobuf length-delimited field")
			return
		}
		start := size
		end := start + int(length)
		value.bytes = data[start:end]
		rest = data[end:]
	case 5:
		if len(data) < 4 {
			err = fmt.Errorf("truncated protobuf fixed32")
			return
		}
		value.fixed32 = binary.LittleEndian.Uint32(data[:4])
		rest = data[4:]
	default:
		err = fmt.Errorf("unsupported protobuf wire type %d", wire)
	}
	return
}

func consumeVarint(data []byte) (uint64, int) {
	var value uint64
	for index := 0; index < len(data) && index < 10; index++ {
		current := data[index]
		if current < 0x80 {
			if index == 9 && current > 1 {
				return 0, -1
			}
			return value | uint64(current)<<uint(7*index), index + 1
		}
		value |= uint64(current&0x7f) << uint(7*index)
	}
	return 0, -1
}

func transportName(value uint64) string {
	switch value {
	case 1:
		return "udp"
	case 2:
		return "tcp"
	case 3:
		return "dot"
	case 4:
		return "doh"
	case 7:
		return "doq"
	default:
		return "unknown"
	}
}
