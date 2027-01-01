package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/florianl/go-nflog/v2"

	"github.com/secentral/secentral/internal/model"
)

const (
	firewallEventWindow   = 10 * time.Second
	firewallEventCapacity = 8192
	firewallEventSnaplen  = 128
)

type firewallEventPrefix struct {
	RuleID string
	Chain  string
	Action string
	Reason string
}

type firewallPacket struct {
	Family   string
	Protocol string
	Src      string
	Dst      string
	SrcPort  string
	DstPort  string
	Length   uint64
	TCPFlags string
	TCPBits  byte
	ICMPType int
	ICMPCode int
}

// FirewallEventCollector consumes the dedicated NFLOG group and keeps a
// bounded, aggregated ring. No packet payload is retained after its network
// and transport headers have been decoded.
type FirewallEventCollector struct {
	cfg Config

	mu             sync.RWMutex
	running        bool
	lastError      string
	dropped        uint64
	nextSequence   uint64
	events         []*model.FirewallEvent
	byID           map[string]*model.FirewallEvent
	interfaceNames map[uint32]string
	internalIfaces map[string]struct{}
	wg             sync.WaitGroup
}

func NewFirewallEventCollector(cfg Config) *FirewallEventCollector {
	collector := &FirewallEventCollector{
		cfg:            cfg,
		events:         make([]*model.FirewallEvent, 0, firewallEventCapacity),
		byID:           make(map[string]*model.FirewallEvent),
		interfaceNames: make(map[uint32]string),
		internalIfaces: make(map[string]struct{}),
	}
	collector.SetInternalInterfaces([]string{cfg.LANIface})
	return collector
}

func (c *FirewallEventCollector) SetInternalInterfaces(interfaces []string) {
	next := make(map[string]struct{}, len(interfaces)+1)
	if name := strings.TrimSpace(c.cfg.LANIface); name != "" {
		next[name] = struct{}{}
	}
	for _, name := range interfaces {
		name = strings.TrimSpace(name)
		if name != "" && name != "lo" && name != c.cfg.WANIface {
			next[name] = struct{}{}
		}
	}
	c.mu.Lock()
	c.internalIfaces = next
	c.mu.Unlock()
}

func (c *FirewallEventCollector) internalInterfaces() map[string]struct{} {
	c.mu.RLock()
	result := make(map[string]struct{}, len(c.internalIfaces))
	for name := range c.internalIfaces {
		result[name] = struct{}{}
	}
	c.mu.RUnlock()
	return result
}

func (c *FirewallEventCollector) Start(ctx context.Context) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.run(ctx)
	}()
}

func (c *FirewallEventCollector) Wait() {
	c.wg.Wait()
}

func (c *FirewallEventCollector) run(ctx context.Context) {
	for ctx.Err() == nil {
		err := c.runSession(ctx)
		if ctx.Err() != nil {
			break
		}
		c.setRuntime(false, err)
		slog.Warn("firewall NFLOG collector stopped; retrying", "err", err)
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			break
		case <-timer.C:
		}
	}
	c.setRuntime(false, nil)
}

func (c *FirewallEventCollector) runSession(ctx context.Context) error {
	nf, err := nflog.Open(&nflog.Config{
		Group:    model.FirewallNFLogGroup,
		Copymode: nflog.CopyPacket,
		Bufsize:  firewallEventSnaplen,
		QThresh:  1,
		Timeout:  10,
	})
	if err != nil {
		return fmt.Errorf("open NFLOG group %d: %w", model.FirewallNFLogGroup, err)
	}
	if err := nf.Con.SetReadBuffer(4 << 20); err != nil {
		slog.Warn("could not enlarge firewall NFLOG receive buffer", "err", err)
	}

	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errorCh := make(chan error, 1)
	hook := func(attrs nflog.Attribute) int {
		c.consume(attrs)
		return 0
	}
	errorHook := func(receiveErr error) int {
		select {
		case errorCh <- receiveErr:
		default:
		}
		return 1
	}
	if err := nf.RegisterWithErrorFunc(sessionCtx, hook, errorHook); err != nil {
		_ = nf.Close()
		return fmt.Errorf("register NFLOG group %d: %w", model.FirewallNFLogGroup, err)
	}
	c.setRuntime(true, nil)
	slog.Info("firewall NFLOG collector active", "group", model.FirewallNFLogGroup)

	var sessionErr error
	select {
	case <-ctx.Done():
	case sessionErr = <-errorCh:
	}
	cancel()
	if closeErr := nf.Close(); closeErr != nil && sessionErr == nil && ctx.Err() == nil {
		sessionErr = closeErr
	}
	if sessionErr == nil && ctx.Err() == nil {
		sessionErr = fmt.Errorf("NFLOG receive loop ended unexpectedly")
	}
	return sessionErr
}

func (c *FirewallEventCollector) setRuntime(running bool, err error) {
	c.mu.Lock()
	c.running = running
	if running {
		c.lastError = ""
	} else if err != nil {
		c.lastError = err.Error()
	}
	c.mu.Unlock()
}

func (c *FirewallEventCollector) consume(attrs nflog.Attribute) {
	prefix, ok := parseFirewallEventPrefix(attrs.Prefix)
	if !ok || attrs.Payload == nil {
		return
	}
	packet, ok := parseFirewallPacket(*attrs.Payload)
	if !ok {
		return
	}
	observedAt := time.Now().UTC()
	if attrs.Timestamp != nil && !attrs.Timestamp.IsZero() {
		observedAt = attrs.Timestamp.UTC()
	}
	inputInterface := c.interfaceName(attrs.InDev)
	outputInterface := c.interfaceName(attrs.OutDev)
	direction := classifyFirewallEventDirection(c.cfg, c.internalInterfaces(), prefix.Chain, inputInterface, outputInterface)
	clientIP, clientPort, remoteIP, remotePort, servicePort := firewallEventEndpoints(direction, packet)
	kind, label := identifyFirewallEvent(prefix, packet)
	event := model.FirewallEvent{
		Mode: c.cfg.Mode, Direction: direction, Family: packet.Family, Protocol: packet.Protocol,
		Src: packet.Src, Dst: packet.Dst, SrcPort: packet.SrcPort, DstPort: packet.DstPort,
		ClientIP: clientIP, ClientPort: clientPort, RemoteIP: remoteIP, RemotePort: remotePort, ServicePort: servicePort,
		InputInterface: inputInterface, OutputInterface: outputInterface,
		Chain: prefix.Chain, Action: prefix.Action, RuleID: prefix.RuleID, Reason: prefix.Reason,
		Kind: kind, Label: label, TCPFlags: packet.TCPFlags, ICMPType: packet.ICMPType, ICMPCode: packet.ICMPCode,
		FirstSeen: observedAt, LastSeen: observedAt, Count: 1, Bytes: packet.Length,
	}
	c.add(event)
}

func (c *FirewallEventCollector) interfaceName(index *uint32) string {
	if index == nil || *index == 0 {
		return ""
	}
	c.mu.RLock()
	name, exists := c.interfaceNames[*index]
	c.mu.RUnlock()
	if exists {
		return name
	}
	name = strconv.FormatUint(uint64(*index), 10)
	if iface, err := net.InterfaceByIndex(int(*index)); err == nil && strings.TrimSpace(iface.Name) != "" {
		name = iface.Name
	}
	c.mu.Lock()
	c.interfaceNames[*index] = name
	c.mu.Unlock()
	return name
}

func (c *FirewallEventCollector) add(event model.FirewallEvent) {
	bucket := event.FirstSeen.Truncate(firewallEventWindow)
	fingerprint := strings.Join([]string{
		bucket.Format(time.RFC3339Nano), event.RuleID, event.Chain, event.Action,
		event.InputInterface, event.OutputInterface, event.Protocol,
		event.Src, event.SrcPort, event.Dst, event.DstPort, event.Kind,
	}, "|")
	sum := sha256.Sum256([]byte(fingerprint))
	event.ID = "nft-" + hex.EncodeToString(sum[:12])

	c.mu.Lock()
	defer c.mu.Unlock()
	if current, exists := c.byID[event.ID]; exists {
		current.LastSeen = event.LastSeen
		current.Count++
		current.Bytes += event.Bytes
		return
	}
	c.nextSequence++
	event.Sequence = c.nextSequence
	stored := event
	c.events = append(c.events, &stored)
	c.byID[event.ID] = &stored
	if len(c.events) <= firewallEventCapacity {
		return
	}
	evicted := c.events[0]
	c.events = c.events[1:]
	if c.byID[evicted.ID] == evicted {
		delete(c.byID, evicted.ID)
	}
	c.dropped++
}

func (c *FirewallEventCollector) Snapshot(since time.Time, limit int) model.FirewallEventSnapshot {
	if limit <= 0 || limit > firewallEventCapacity {
		limit = 1000
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	result := model.FirewallEventSnapshot{
		Running: c.running, LastError: c.lastError, Dropped: c.dropped,
		Events: make([]model.FirewallEvent, 0, min(limit, len(c.events))),
	}
	for index := len(c.events) - 1; index >= 0 && len(result.Events) < limit; index-- {
		event := c.events[index]
		if !since.IsZero() && event.LastSeen.Before(since) {
			continue
		}
		result.Events = append(result.Events, *event)
	}
	return result
}

func parseFirewallEventPrefix(value *string) (firewallEventPrefix, bool) {
	if value == nil {
		return firewallEventPrefix{}, false
	}
	parts := strings.Split(strings.TrimSpace(*value), "|")
	if len(parts) != 5 || parts[0] != "SCFW1" {
		return firewallEventPrefix{}, false
	}
	for _, value := range parts[1:] {
		if strings.TrimSpace(value) == "" {
			return firewallEventPrefix{}, false
		}
	}
	return firewallEventPrefix{RuleID: parts[1], Chain: parts[2], Action: parts[3], Reason: parts[4]}, true
}

func parseFirewallPacket(payload []byte) (firewallPacket, bool) {
	if len(payload) < 1 {
		return firewallPacket{}, false
	}
	switch payload[0] >> 4 {
	case 4:
		return parseFirewallIPv4(payload)
	case 6:
		return parseFirewallIPv6(payload)
	default:
		return firewallPacket{}, false
	}
}

func parseFirewallIPv4(payload []byte) (firewallPacket, bool) {
	if len(payload) < 20 {
		return firewallPacket{}, false
	}
	headerLength := int(payload[0]&0x0f) * 4
	if headerLength < 20 || headerLength > len(payload) {
		return firewallPacket{}, false
	}
	totalLength := int(binary.BigEndian.Uint16(payload[2:4]))
	if totalLength < headerLength {
		totalLength = len(payload)
	}
	packet := firewallPacket{
		Family: "ipv4", Protocol: firewallProtocolName(payload[9]),
		Src: net.IP(payload[12:16]).String(), Dst: net.IP(payload[16:20]).String(),
		Length: uint64(totalLength), ICMPType: -1, ICMPCode: -1,
	}
	fragmentOffset := binary.BigEndian.Uint16(payload[6:8]) & 0x1fff
	if fragmentOffset == 0 {
		parseFirewallTransport(payload, headerLength, payload[9], &packet)
	}
	return packet, true
}

func parseFirewallIPv6(payload []byte) (firewallPacket, bool) {
	if len(payload) < 40 {
		return firewallPacket{}, false
	}
	nextHeader := payload[6]
	offset := 40
	parseTransport := true
	for extensions := 0; extensions < 8; extensions++ {
		switch nextHeader {
		case 0, 43, 60:
			if offset+2 > len(payload) {
				return firewallPacket{}, false
			}
			nextHeader, offset = payload[offset], offset+(int(payload[offset+1])+1)*8
		case 44:
			if offset+8 > len(payload) {
				return firewallPacket{}, false
			}
			if binary.BigEndian.Uint16(payload[offset+2:offset+4])&0xfff8 != 0 {
				parseTransport = false
			}
			nextHeader, offset = payload[offset], offset+8
		case 51:
			if offset+2 > len(payload) {
				return firewallPacket{}, false
			}
			nextHeader, offset = payload[offset], offset+(int(payload[offset+1])+2)*4
		default:
			extensions = 8
		}
	}
	if offset > len(payload) {
		return firewallPacket{}, false
	}
	packet := firewallPacket{
		Family: "ipv6", Protocol: firewallProtocolName(nextHeader),
		Src: net.IP(payload[8:24]).String(), Dst: net.IP(payload[24:40]).String(),
		Length: uint64(binary.BigEndian.Uint16(payload[4:6])) + 40, ICMPType: -1, ICMPCode: -1,
	}
	if parseTransport {
		parseFirewallTransport(payload, offset, nextHeader, &packet)
	}
	return packet, true
}

func parseFirewallTransport(payload []byte, offset int, protocol byte, packet *firewallPacket) {
	if offset < 0 || offset > len(payload) {
		return
	}
	switch protocol {
	case 6:
		if offset+20 > len(payload) {
			return
		}
		packet.SrcPort = strconv.Itoa(int(binary.BigEndian.Uint16(payload[offset : offset+2])))
		packet.DstPort = strconv.Itoa(int(binary.BigEndian.Uint16(payload[offset+2 : offset+4])))
		packet.TCPBits = payload[offset+13]
		packet.TCPFlags = firewallTCPFlags(packet.TCPBits)
	case 17:
		if offset+8 > len(payload) {
			return
		}
		packet.SrcPort = strconv.Itoa(int(binary.BigEndian.Uint16(payload[offset : offset+2])))
		packet.DstPort = strconv.Itoa(int(binary.BigEndian.Uint16(payload[offset+2 : offset+4])))
	case 1, 58:
		if offset+2 > len(payload) {
			return
		}
		packet.ICMPType = int(payload[offset])
		packet.ICMPCode = int(payload[offset+1])
	}
}

func firewallProtocolName(protocol byte) string {
	switch protocol {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	default:
		return strconv.Itoa(int(protocol))
	}
}

func firewallTCPFlags(flags byte) string {
	type flagName struct {
		mask byte
		name string
	}
	values := []flagName{{0x02, "SYN"}, {0x10, "ACK"}, {0x04, "RST"}, {0x01, "FIN"}, {0x08, "PSH"}, {0x20, "URG"}, {0x40, "ECE"}, {0x80, "CWR"}}
	result := make([]string, 0, 4)
	for _, value := range values {
		if flags&value.mask != 0 {
			result = append(result, value.name)
		}
	}
	return strings.Join(result, ",")
}

func classifyFirewallEventDirection(cfg Config, internalIfaces map[string]struct{}, chain, inputInterface, outputInterface string) string {
	switch chain {
	case "input":
		return "local-inbound"
	case "output":
		return "local-outbound"
	case "forward":
		if cfg.Mode.IsGateway() {
			_, inputInternal := internalIfaces[inputInterface]
			_, outputInternal := internalIfaces[outputInterface]
			switch {
			case inputInternal && outputInternal:
				return "lateral"
			case inputInternal:
				return "outbound"
			case outputInternal:
				return "inbound"
			default:
				return "transit"
			}
		}
		return "transit"
	default:
		return "unknown"
	}
}

func firewallEventEndpoints(direction string, packet firewallPacket) (clientIP, clientPort, remoteIP, remotePort, servicePort string) {
	if strings.Contains(direction, "inbound") {
		return packet.Dst, packet.DstPort, packet.Src, packet.SrcPort, packet.DstPort
	}
	return packet.Src, packet.SrcPort, packet.Dst, packet.DstPort, packet.DstPort
}

func identifyFirewallEvent(prefix firewallEventPrefix, packet firewallPacket) (string, string) {
	switch prefix.Reason {
	case "invalid":
		return "invalid-packet", "Pacote inválido bloqueado"
	case "blocklist":
		return "ip-blocklist", "Endereço bloqueado por lista IP"
	}
	if prefix.Action == "reject" {
		return "policy-reject", "Pacote rejeitado por política"
	}
	defaultSuffix := ""
	if prefix.Reason == "default-policy" {
		defaultSuffix = " pela política padrão"
	}
	switch packet.Protocol {
	case "tcp":
		if packet.TCPBits&0x02 != 0 && packet.TCPBits&0x10 == 0 {
			return "tcp-syn", "Tentativa TCP SYN bloqueada" + defaultSuffix
		}
		return "tcp-packet", "Pacote TCP bloqueado" + defaultSuffix
	case "udp":
		return "udp-datagram", "Datagrama UDP bloqueado" + defaultSuffix
	case "icmp":
		if packet.ICMPType == 8 {
			return "icmp-echo", "Ping ICMP bloqueado" + defaultSuffix
		}
		return "icmp-packet", "Pacote ICMP bloqueado" + defaultSuffix
	case "icmpv6":
		if packet.ICMPType == 128 {
			return "icmp-echo", "Ping ICMPv6 bloqueado" + defaultSuffix
		}
		return "icmp-packet", "Pacote ICMPv6 bloqueado" + defaultSuffix
	default:
		if defaultSuffix != "" {
			return "default-policy", "Pacote bloqueado pela política padrão"
		}
		return "policy-drop", "Pacote bloqueado por política"
	}
}
