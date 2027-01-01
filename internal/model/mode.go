package model

import (
	"fmt"
	"strings"
)

// OperatingMode defines the two supported SECENTRAL deployment models.
type OperatingMode string

const (
	ModeHost    OperatingMode = "host"
	ModeGateway OperatingMode = "gateway"
)

// ParseOperatingMode normalizes and validates a mode value.
func ParseOperatingMode(value string) (OperatingMode, error) {
	switch OperatingMode(strings.ToLower(strings.TrimSpace(value))) {
	case ModeHost:
		return ModeHost, nil
	case ModeGateway:
		return ModeGateway, nil
	default:
		return "", fmt.Errorf("invalid operating mode %q: expected host or gateway", value)
	}
}

// NormalizeOperatingMode returns a valid mode, falling back to host.
func NormalizeOperatingMode(value string) OperatingMode {
	mode, err := ParseOperatingMode(value)
	if err != nil {
		return ModeHost
	}
	return mode
}

func (m OperatingMode) String() string {
	return string(m)
}

func (m OperatingMode) IsHost() bool {
	return m == ModeHost
}

func (m OperatingMode) IsGateway() bool {
	return m == ModeGateway
}
