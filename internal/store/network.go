package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func (s *DB) ListInterfaceProfiles() (map[string]model.InterfaceProfile, error) {
	rows, err := s.db.Query(`SELECT name,role,display_name,link_managed,admin_up,mtu,address_mode,ipv4_json,ipv6_json,updated_at FROM network_interface_profiles`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]model.InterfaceProfile{}
	for rows.Next() {
		var profile model.InterfaceProfile
		var linkManaged, adminUp int
		var ipv4JSON, ipv6JSON, updated string
		if err := rows.Scan(&profile.Name, &profile.Role, &profile.DisplayName,
			&linkManaged, &adminUp, &profile.MTU, &profile.AddressMode, &ipv4JSON, &ipv6JSON, &updated); err != nil {
			return nil, err
		}
		profile.LinkManaged = linkManaged == 1
		profile.AdminUp = adminUp == 1
		if profile.AddressMode == "" {
			profile.AddressMode = "system"
		}
		if err := decodeStoredJSON("interface "+profile.Name+" IPv4", ipv4JSON, &profile.IPv4); err != nil {
			return nil, err
		}
		if err := decodeStoredJSON("interface "+profile.Name+" IPv6", ipv6JSON, &profile.IPv6); err != nil {
			return nil, err
		}
		profile.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		result[profile.Name] = profile
	}
	return result, rows.Err()
}

func (s *DB) SaveInterfaceProfile(profile model.InterfaceProfile) error {
	profile.Name = strings.TrimSpace(profile.Name)
	profile.Role = strings.ToLower(strings.TrimSpace(profile.Role))
	if profile.Role == "" {
		profile.Role = "unassigned"
	}
	switch profile.Role {
	case "host", "wan", "internal", "lan", "dmz", "guest", "iot", "unassigned":
	default:
		return fmt.Errorf("invalid interface role %q", profile.Role)
	}
	profile.AddressMode = strings.ToLower(strings.TrimSpace(profile.AddressMode))
	if profile.AddressMode == "" {
		profile.AddressMode = "system"
	}
	if profile.AddressMode != "system" && profile.AddressMode != "none" && profile.AddressMode != "static" {
		return fmt.Errorf("invalid interface address mode %q", profile.AddressMode)
	}
	if profile.AddressMode == "system" || profile.AddressMode == "none" {
		profile.IPv4 = nil
		profile.IPv6 = nil
	}
	ipv4JSON, err := json.Marshal(profile.IPv4)
	if err != nil {
		return err
	}
	ipv6JSON, err := json.Marshal(profile.IPv6)
	if err != nil {
		return err
	}
	profile.UpdatedAt = time.Now().UTC()
	_, err = s.db.Exec(`INSERT INTO network_interface_profiles(name,role,display_name,
		link_managed,admin_up,mtu,address_mode,ipv4_json,ipv6_json,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET role=excluded.role,
		display_name=excluded.display_name,link_managed=excluded.link_managed,
		admin_up=excluded.admin_up,mtu=excluded.mtu,address_mode=excluded.address_mode,
		ipv4_json=excluded.ipv4_json,ipv6_json=excluded.ipv6_json,updated_at=excluded.updated_at`,
		profile.Name, profile.Role, strings.TrimSpace(profile.DisplayName),
		boolToInt(profile.LinkManaged), boolToInt(profile.AdminUp), profile.MTU,
		profile.AddressMode, string(ipv4JSON), string(ipv6JSON), profile.UpdatedAt.Format(time.RFC3339))
	return err
}

func (s *DB) ListVLANConfigs() ([]model.VLANConfig, error) {
	rows, err := s.db.Query(`SELECT name,parent,vlan_id,mtu,ipv4_json,ipv6_json,admin_up
		FROM network_vlans ORDER BY parent,vlan_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []model.VLANConfig{}
	for rows.Next() {
		var config model.VLANConfig
		var ipv4JSON, ipv6JSON string
		var adminUp int
		if err := rows.Scan(&config.Name, &config.Parent, &config.VLANID, &config.MTU,
			&ipv4JSON, &ipv6JSON, &adminUp); err != nil {
			return nil, err
		}
		if err := decodeStoredJSON("VLAN "+config.Name+" IPv4", ipv4JSON, &config.IPv4); err != nil {
			return nil, err
		}
		if err := decodeStoredJSON("VLAN "+config.Name+" IPv6", ipv6JSON, &config.IPv6); err != nil {
			return nil, err
		}
		config.AdminUp = adminUp == 1
		result = append(result, config)
	}
	return result, rows.Err()
}

func (s *DB) SaveVLANConfig(config model.VLANConfig) error {
	ipv4JSON, err := json.Marshal(config.IPv4)
	if err != nil {
		return err
	}
	ipv6JSON, err := json.Marshal(config.IPv6)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO network_vlans(name,parent,vlan_id,mtu,ipv4_json,
		ipv6_json,admin_up,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET
		parent=excluded.parent,vlan_id=excluded.vlan_id,mtu=excluded.mtu,
		ipv4_json=excluded.ipv4_json,ipv6_json=excluded.ipv6_json,
		admin_up=excluded.admin_up,updated_at=excluded.updated_at`,
		config.Name, config.Parent, config.VLANID, config.MTU, string(ipv4JSON),
		string(ipv6JSON), boolToInt(config.AdminUp), time.Now().UTC().Format(time.RFC3339))
	return err
}

func (s *DB) DeleteVLANConfig(name string) error {
	_, err := s.db.Exec(`DELETE FROM network_vlans WHERE name=?`, strings.TrimSpace(name))
	return err
}

func (s *DB) ListVirtualInterfaceConfigs() ([]model.VirtualInterfaceConfig, error) {
	rows, err := s.db.Query(`SELECT name,kind,members_json,mtu,ipv4_json,ipv6_json,
		admin_up FROM network_virtual_interfaces ORDER BY kind,name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []model.VirtualInterfaceConfig{}
	for rows.Next() {
		var config model.VirtualInterfaceConfig
		var membersJSON, ipv4JSON, ipv6JSON string
		var adminUp int
		if err := rows.Scan(&config.Name, &config.Kind, &membersJSON, &config.MTU,
			&ipv4JSON, &ipv6JSON, &adminUp); err != nil {
			return nil, err
		}
		if err := decodeStoredJSON(config.Kind+" "+config.Name+" members", membersJSON, &config.Members); err != nil {
			return nil, err
		}
		if err := decodeStoredJSON(config.Kind+" "+config.Name+" IPv4", ipv4JSON, &config.IPv4); err != nil {
			return nil, err
		}
		if err := decodeStoredJSON(config.Kind+" "+config.Name+" IPv6", ipv6JSON, &config.IPv6); err != nil {
			return nil, err
		}
		config.AdminUp = adminUp == 1
		result = append(result, config)
	}
	return result, rows.Err()
}

func (s *DB) SaveVirtualInterfaceConfig(config model.VirtualInterfaceConfig) error {
	membersJSON, err := json.Marshal(config.Members)
	if err != nil {
		return err
	}
	ipv4JSON, err := json.Marshal(config.IPv4)
	if err != nil {
		return err
	}
	ipv6JSON, err := json.Marshal(config.IPv6)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO network_virtual_interfaces(name,kind,members_json,
		mtu,ipv4_json,ipv6_json,admin_up,updated_at) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET kind=excluded.kind,members_json=excluded.members_json,
		mtu=excluded.mtu,ipv4_json=excluded.ipv4_json,ipv6_json=excluded.ipv6_json,
		admin_up=excluded.admin_up,updated_at=excluded.updated_at`, config.Name, config.Kind,
		string(membersJSON), config.MTU, string(ipv4JSON), string(ipv6JSON),
		boolToInt(config.AdminUp), time.Now().UTC().Format(time.RFC3339))
	return err
}

func (s *DB) DeleteVirtualInterfaceConfig(name string) error {
	_, err := s.db.Exec(`DELETE FROM network_virtual_interfaces WHERE name=?`, strings.TrimSpace(name))
	return err
}

func (s *DB) DeleteInterfaceProfile(name string) error {
	_, err := s.db.Exec(`DELETE FROM network_interface_profiles WHERE name=?`, strings.TrimSpace(name))
	return err
}

func (s *DB) ListStoredRoutes() ([]model.StoredRoute, error) {
	rows, err := s.db.Query(`SELECT id,family,destination,gateway,interface,metric,enabled,
		description,created_at,updated_at FROM network_routes ORDER BY metric,destination`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []model.StoredRoute{}
	for rows.Next() {
		var route model.StoredRoute
		var enabled int
		var created, updated string
		if err := rows.Scan(&route.ID, &route.Family, &route.Destination, &route.Gateway,
			&route.Interface, &route.Metric, &enabled, &route.Description, &created, &updated); err != nil {
			return nil, err
		}
		route.Enabled = enabled == 1
		route.CreatedAt, _ = time.Parse(time.RFC3339, created)
		route.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		result = append(result, route)
	}
	return result, rows.Err()
}

func (s *DB) SaveStoredRoute(route model.StoredRoute) error {
	now := time.Now().UTC()
	if route.CreatedAt.IsZero() {
		route.CreatedAt = now
	}
	route.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO network_routes(id,family,destination,gateway,interface,
		metric,enabled,description,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET family=excluded.family,destination=excluded.destination,
		gateway=excluded.gateway,interface=excluded.interface,metric=excluded.metric,
		enabled=excluded.enabled,description=excluded.description,updated_at=excluded.updated_at`,
		route.ID, route.Family, route.Destination, route.Gateway, route.Interface,
		route.Metric, boolToInt(route.Enabled), route.Description,
		route.CreatedAt.Format(time.RFC3339), route.UpdatedAt.Format(time.RFC3339))
	return err
}

func (s *DB) DeleteStoredRoute(id string) error {
	result, err := s.db.Exec(`DELETE FROM network_routes WHERE id=?`, id)
	if err != nil {
		return err
	}
	count, _ := result.RowsAffected()
	if count == 0 {
		return fmt.Errorf("route %s not found", id)
	}
	return nil
}

func (s *DB) ListManagedGateways() ([]model.ManagedGateway, error) {
	rows, err := s.db.Query(`SELECT id,name,family,address,interface,metric,enabled,
		description,created_at,updated_at FROM network_gateways ORDER BY metric,name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []model.ManagedGateway{}
	for rows.Next() {
		var gateway model.ManagedGateway
		var enabled int
		var created, updated string
		if err := rows.Scan(&gateway.ID, &gateway.Name, &gateway.Family, &gateway.Address,
			&gateway.Interface, &gateway.Metric, &enabled, &gateway.Description,
			&created, &updated); err != nil {
			return nil, err
		}
		gateway.Enabled = enabled == 1
		gateway.CreatedAt, _ = time.Parse(time.RFC3339, created)
		gateway.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		result = append(result, gateway)
	}
	return result, rows.Err()
}

func (s *DB) SaveManagedGateway(gateway model.ManagedGateway) error {
	now := time.Now().UTC()
	if gateway.CreatedAt.IsZero() {
		gateway.CreatedAt = now
	}
	gateway.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO network_gateways(id,name,family,address,interface,
		metric,enabled,description,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,family=excluded.family,
		address=excluded.address,interface=excluded.interface,metric=excluded.metric,
		enabled=excluded.enabled,description=excluded.description,updated_at=excluded.updated_at`,
		gateway.ID, strings.TrimSpace(gateway.Name), gateway.Family, gateway.Address,
		gateway.Interface, gateway.Metric, boolToInt(gateway.Enabled),
		strings.TrimSpace(gateway.Description), gateway.CreatedAt.Format(time.RFC3339),
		gateway.UpdatedAt.Format(time.RFC3339))
	return err
}

func (s *DB) DeleteManagedGateway(id string) error {
	result, err := s.db.Exec(`DELETE FROM network_gateways WHERE id=?`, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	count, _ := result.RowsAffected()
	if count == 0 {
		return fmt.Errorf("gateway %s not found", id)
	}
	return nil
}

func (s *DB) LoadDHCPConfig() (model.DHCPConfig, error) {
	config := model.DHCPConfig{Netmask: "255.255.255.0", Domain: "lan",
		LeaseTimeMinutes: 720, Authoritative: true, DNS: []string{}, Scopes: []model.DHCPScope{}}
	var enabled, authoritative int
	var dnsJSON string
	err := s.db.QueryRow(`SELECT enabled,interface,range_start,range_end,netmask,gateway,
		dns_json,domain,lease_time_minutes,authoritative FROM dhcp_config WHERE id=1`).Scan(
		&enabled, &config.Interface, &config.RangeStart, &config.RangeEnd, &config.Netmask,
		&config.Gateway, &dnsJSON, &config.Domain, &config.LeaseTimeMinutes, &authoritative)
	if err != nil && err != sql.ErrNoRows {
		return config, err
	}
	if err == nil {
		config.Enabled = enabled == 1
		config.Authoritative = authoritative == 1
		if err := decodeStoredJSON("DHCP DNS servers", dnsJSON, &config.DNS); err != nil {
			return config, err
		}
	}
	scopeRows, scopeErr := s.db.Query(`SELECT id,name,enabled,interface,range_start,range_end,
		netmask,gateway,dns_json,domain,lease_time_minutes,authoritative,ipv6_mode,
		ipv6_range_start,ipv6_range_end,ipv6_prefix_length,ipv6_dns_json
		FROM dhcp_scopes ORDER BY name COLLATE NOCASE,id`)
	if scopeErr != nil {
		return config, scopeErr
	}
	for scopeRows.Next() {
		var scope model.DHCPScope
		var scopeEnabled, scopeAuthoritative int
		var scopeDNS, scopeIPv6DNS string
		if scanErr := scopeRows.Scan(&scope.ID, &scope.Name, &scopeEnabled, &scope.Interface,
			&scope.RangeStart, &scope.RangeEnd, &scope.Netmask, &scope.Gateway, &scopeDNS,
			&scope.Domain, &scope.LeaseTimeMinutes, &scopeAuthoritative, &scope.IPv6Mode,
			&scope.IPv6RangeStart, &scope.IPv6RangeEnd, &scope.IPv6PrefixLength,
			&scopeIPv6DNS); scanErr != nil {
			scopeRows.Close()
			return config, scanErr
		}
		scope.Enabled = scopeEnabled == 1
		scope.Authoritative = scopeAuthoritative == 1
		if err := decodeStoredJSON("DHCP scope "+scope.ID+" DNS servers", scopeDNS, &scope.DNS); err != nil {
			scopeRows.Close()
			return config, err
		}
		if err := decodeStoredJSON("DHCP scope "+scope.ID+" IPv6 DNS servers", scopeIPv6DNS, &scope.IPv6DNS); err != nil {
			scopeRows.Close()
			return config, err
		}
		if scope.DNS == nil {
			scope.DNS = []string{}
		}
		if scope.IPv6DNS == nil {
			scope.IPv6DNS = []string{}
		}
		config.Scopes = append(config.Scopes, scope)
	}
	if scopeErr = scopeRows.Err(); scopeErr != nil {
		scopeRows.Close()
		return config, scopeErr
	}
	scopeRows.Close()
	// Present a pre-multi-network configuration as a first-class scope. It is
	// persisted in dhcp_scopes the next time the operator saves the page.
	if len(config.Scopes) == 0 && strings.TrimSpace(config.Interface) != "" {
		config.Scopes = append(config.Scopes, model.DHCPScope{
			ID: "legacy-main", Name: "LAN principal", Enabled: true,
			Interface: config.Interface, RangeStart: config.RangeStart, RangeEnd: config.RangeEnd,
			Netmask: config.Netmask, Gateway: config.Gateway, DNS: append([]string(nil), config.DNS...),
			Domain: config.Domain, LeaseTimeMinutes: config.LeaseTimeMinutes,
			Authoritative: config.Authoritative, IPv6Mode: "off", IPv6PrefixLength: 64,
			IPv6DNS: []string{},
		})
	}
	if len(config.Scopes) > 0 {
		mirrorDHCPScope(&config, config.Scopes[0])
	}
	if config.DNS == nil {
		config.DNS = []string{}
	}
	if config.Scopes == nil {
		config.Scopes = []model.DHCPScope{}
	}
	reservations, reservationErr := s.ListDHCPReservations()
	if len(config.Scopes) == 1 {
		for index := range reservations {
			if strings.TrimSpace(reservations[index].ScopeID) == "" {
				reservations[index].ScopeID = config.Scopes[0].ID
			}
		}
	}
	config.Reservations = reservations
	if config.Reservations == nil {
		config.Reservations = []model.DHCPReservation{}
	}
	return config, reservationErr
}

func (s *DB) SaveDHCPConfig(config model.DHCPConfig) error {
	scopes := append([]model.DHCPScope(nil), config.Scopes...)
	if len(scopes) == 0 && strings.TrimSpace(config.Interface) != "" {
		scopes = append(scopes, model.DHCPScope{ID: "legacy-main", Name: "LAN principal",
			Enabled: true, Interface: config.Interface, RangeStart: config.RangeStart,
			RangeEnd: config.RangeEnd, Netmask: config.Netmask, Gateway: config.Gateway,
			DNS: append([]string(nil), config.DNS...), Domain: config.Domain,
			LeaseTimeMinutes: config.LeaseTimeMinutes, Authoritative: config.Authoritative,
			IPv6Mode: "off", IPv6PrefixLength: 64, IPv6DNS: []string{}})
	}
	if len(scopes) > 0 {
		mirrorDHCPScope(&config, scopes[0])
	}
	if config.DNS == nil {
		config.DNS = []string{}
	}
	dns, err := json.Marshal(config.DNS)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO dhcp_config(id,enabled,interface,range_start,range_end,
		netmask,gateway,dns_json,domain,lease_time_minutes,authoritative,updated_at)
		VALUES(1,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,
		interface=excluded.interface,range_start=excluded.range_start,range_end=excluded.range_end,
		netmask=excluded.netmask,gateway=excluded.gateway,dns_json=excluded.dns_json,
		domain=excluded.domain,lease_time_minutes=excluded.lease_time_minutes,
		authoritative=excluded.authoritative,updated_at=excluded.updated_at`,
		boolToInt(config.Enabled), config.Interface, config.RangeStart, config.RangeEnd,
		config.Netmask, config.Gateway, string(dns), config.Domain, config.LeaseTimeMinutes,
		boolToInt(config.Authoritative), time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM dhcp_scopes`); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, scope := range scopes {
		if scope.DNS == nil {
			scope.DNS = []string{}
		}
		if scope.IPv6DNS == nil {
			scope.IPv6DNS = []string{}
		}
		scopeDNS, marshalErr := json.Marshal(scope.DNS)
		if marshalErr != nil {
			return marshalErr
		}
		scopeIPv6DNS, marshalErr := json.Marshal(scope.IPv6DNS)
		if marshalErr != nil {
			return marshalErr
		}
		if _, err = tx.Exec(`INSERT INTO dhcp_scopes(id,name,enabled,interface,range_start,
			range_end,netmask,gateway,dns_json,domain,lease_time_minutes,authoritative,
			ipv6_mode,ipv6_range_start,ipv6_range_end,ipv6_prefix_length,ipv6_dns_json,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, scope.ID, scope.Name,
			boolToInt(scope.Enabled), scope.Interface, scope.RangeStart, scope.RangeEnd,
			scope.Netmask, scope.Gateway, string(scopeDNS), scope.Domain,
			scope.LeaseTimeMinutes, boolToInt(scope.Authoritative), scope.IPv6Mode,
			scope.IPv6RangeStart, scope.IPv6RangeEnd, scope.IPv6PrefixLength,
			string(scopeIPv6DNS), now); err != nil {
			return err
		}
	}
	for _, reservation := range config.Reservations {
		if strings.TrimSpace(reservation.ID) == "" || strings.TrimSpace(reservation.ScopeID) == "" {
			continue
		}
		if _, err = tx.Exec(`UPDATE dhcp_reservations SET scope_id=?,updated_at=? WHERE id=?`,
			reservation.ScopeID, now, reservation.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *DB) ListDHCPReservations() ([]model.DHCPReservation, error) {
	rows, err := s.db.Query(`SELECT id,scope_id,hostname,mac,client_id,ipv4,duid,ipv6,
		device_type,comment FROM dhcp_reservations ORDER BY scope_id,ipv4`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []model.DHCPReservation{}
	for rows.Next() {
		var reservation model.DHCPReservation
		if err := rows.Scan(&reservation.ID, &reservation.ScopeID, &reservation.Hostname,
			&reservation.MAC, &reservation.ClientID, &reservation.IPv4, &reservation.DUID,
			&reservation.IPv6, &reservation.DeviceType, &reservation.Comment); err != nil {
			return nil, err
		}
		result = append(result, reservation)
	}
	return result, rows.Err()
}

func (s *DB) SaveDHCPReservation(reservation model.DHCPReservation) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`INSERT INTO dhcp_reservations(id,scope_id,hostname,mac,client_id,
		ipv4,duid,ipv6,device_type,comment,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET scope_id=excluded.scope_id,
		hostname=excluded.hostname,mac=excluded.mac,client_id=excluded.client_id,
		ipv4=excluded.ipv4,duid=excluded.duid,ipv6=excluded.ipv6,
		device_type=excluded.device_type,comment=excluded.comment,updated_at=excluded.updated_at`,
		reservation.ID, reservation.ScopeID, reservation.Hostname, strings.ToLower(reservation.MAC),
		reservation.ClientID, reservation.IPv4, strings.ToLower(reservation.DUID),
		reservation.IPv6, reservation.DeviceType, reservation.Comment, now, now)
	return err
}

func mirrorDHCPScope(config *model.DHCPConfig, scope model.DHCPScope) {
	config.Interface = scope.Interface
	config.RangeStart = scope.RangeStart
	config.RangeEnd = scope.RangeEnd
	config.Netmask = scope.Netmask
	config.Gateway = scope.Gateway
	config.DNS = append([]string{}, scope.DNS...)
	config.Domain = scope.Domain
	config.LeaseTimeMinutes = scope.LeaseTimeMinutes
	config.Authoritative = scope.Authoritative
}

func (s *DB) DeleteDHCPReservation(id string) error {
	_, err := s.db.Exec(`DELETE FROM dhcp_reservations WHERE id=?`, id)
	return err
}

func (s *DB) UpsertNetworkDevice(device model.NetworkDevice) error {
	now := time.Now().UTC()
	if device.FirstSeen.IsZero() {
		device.FirstSeen = now
	}
	if device.LastSeen.IsZero() {
		device.LastSeen = now
	}
	ipv6, _ := json.Marshal(device.IPv6)
	_, err := s.db.Exec(`INSERT INTO network_devices(mac,hostname,custom_name,vendor,device_type,
		interface,ipv4,ipv6_json,source,confidence,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(mac) DO UPDATE SET hostname=CASE WHEN excluded.hostname<>'' THEN excluded.hostname ELSE network_devices.hostname END,
		vendor=CASE WHEN excluded.vendor<>'' THEN excluded.vendor ELSE network_devices.vendor END,
		device_type=CASE WHEN excluded.device_type<>'generic' THEN excluded.device_type ELSE network_devices.device_type END,
		interface=excluded.interface,ipv4=CASE WHEN excluded.ipv4<>'' THEN excluded.ipv4 ELSE network_devices.ipv4 END,
		ipv6_json=CASE WHEN excluded.ipv6_json<>'[]' THEN excluded.ipv6_json ELSE network_devices.ipv6_json END,
		source=excluded.source,confidence=excluded.confidence,last_seen=excluded.last_seen`,
		strings.ToLower(device.MAC), device.Hostname, device.CustomName, device.Vendor,
		device.DeviceType, device.Interface, device.IPv4, string(ipv6), device.Source,
		device.Confidence, device.FirstSeen.Format(time.RFC3339), device.LastSeen.Format(time.RFC3339))
	return err
}

func (s *DB) ListNetworkDevices() ([]model.NetworkDevice, error) {
	rows, err := s.db.Query(`SELECT mac,hostname,custom_name,vendor,device_type,interface,ipv4,
		ipv6_json,source,confidence,first_seen,last_seen FROM network_devices ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []model.NetworkDevice{}
	for rows.Next() {
		var device model.NetworkDevice
		var ipv6JSON, firstSeen, lastSeen string
		if err := rows.Scan(&device.MAC, &device.Hostname, &device.CustomName, &device.Vendor,
			&device.DeviceType, &device.Interface, &device.IPv4, &ipv6JSON, &device.Source,
			&device.Confidence, &firstSeen, &lastSeen); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ipv6JSON), &device.IPv6)
		device.FirstSeen, _ = time.Parse(time.RFC3339, firstSeen)
		device.LastSeen, _ = time.Parse(time.RFC3339, lastSeen)
		result = append(result, device)
	}
	return result, rows.Err()
}

func (s *DB) UpdateNetworkDeviceIdentity(mac, name, deviceType string) error {
	_, err := s.db.Exec(`UPDATE network_devices SET custom_name=?,device_type=? WHERE mac=?`,
		strings.TrimSpace(name), strings.TrimSpace(deviceType), strings.ToLower(strings.TrimSpace(mac)))
	return err
}

func (s *DB) ForgetNetworkDevice(mac string) error {
	_, err := s.db.Exec(`DELETE FROM network_devices WHERE mac=?`, strings.ToLower(strings.TrimSpace(mac)))
	return err
}
