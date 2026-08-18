package service

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
)

type transportBits uint8

const (
	transportTCP transportBits = 1 << iota
	transportUDP
)

func inboundTransports(protocol model.Protocol, streamSettings, settings string) transportBits {
	// protocols that ignore streamSettings entirely.
	switch protocol {
	case model.Hysteria, model.WireGuard:
		return transportUDP
	case model.MTProto:
		return transportTCP
	}

	var bits transportBits

	// peek at streamSettings.network to spot udp-based transports.
	// parse errors are non-fatal: missing or weird streamSettings just
	// keeps the default tcp bit below.
	network := ""
	if streamSettings != "" {
		var ss map[string]any
		if json.Unmarshal([]byte(streamSettings), &ss) == nil {
			if n, _ := ss["network"].(string); n != "" {
				network = n
			}
		}
	}
	switch network {
	case "kcp", "quic":
		bits |= transportUDP
	default:
		bits |= transportTCP
	}

	// a few protocols carry their L4 choice in settings instead of (or in
	// addition to) streamSettings: SS / Tunnel via a CSV field that wins
	// outright, Mixed via an additive udp boolean.
	if settings != "" {
		var st map[string]any
		if json.Unmarshal([]byte(settings), &st) == nil {
			switch protocol {
			case model.Shadowsocks, model.Tunnel:
				key := "network"
				if protocol == model.Tunnel {
					key = "allowedNetwork"
				}
				if n, ok := st[key].(string); ok && n != "" {
					bits = 0
					for part := range strings.SplitSeq(n, ",") {
						switch strings.TrimSpace(part) {
						case "tcp":
							bits |= transportTCP
						case "udp":
							bits |= transportUDP
						}
					}
				}
			case model.Mixed:
				// socks/http "mixed" inbound: settings.udp=true means it
				// also relays udp on the same port (socks5 udp associate).
				if udpOn, _ := st["udp"].(bool); udpOn {
					bits |= transportUDP
				}
			}
		}
	}

	// safety net: never return zero, even if every parse failed.
	if bits == 0 {
		bits = transportTCP
	}
	return bits
}

func listenOverlaps(a, b string) bool {
	if isAnyListen(a) || isAnyListen(b) {
		return true
	}
	return a == b
}

func isAnyListen(s string) bool {
	return s == "" || s == "0.0.0.0" || s == "::" || s == "::0"
}

// sanitizeIdentifier lowercases the input, replaces every non-alphanumeric
// character with '-', collapses consecutive '-', trims leading/trailing '-',
// and caps the result at 20 characters.
func sanitizeIdentifier(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteRune('-')
			prevDash = true
		}
	}
	result := strings.Trim(b.String(), "-")
	if len(result) > 20 {
		result = result[:20]
	}
	return result
}

// inboundRoutingIdentifier parses streamSettings to extract the routing
// identifier used for shared-port disambiguation: SNI for tls/reality,
// Path for none-security http-based transports.
func inboundRoutingIdentifier(protocol model.Protocol, streamSettings, settings string) (kind string, value string) {
	// MTProto stores its SNI-like identifier in the Settings JSON under
	// "fakeTlsDomain", not in StreamSettings.  Extract it first so the
	// rest of the function only needs to handle protocols that use
	// streamSettings.
	if protocol == model.MTProto && settings != "" {
		var st map[string]any
		if json.Unmarshal([]byte(settings), &st) == nil {
			if domain, _ := st["fakeTlsDomain"].(string); domain != "" {
				return "SNI", domain
			}
		}
		return "", ""
	}

	if streamSettings == "" {
		return "", ""
	}
	var ss map[string]any
	if err := json.Unmarshal([]byte(streamSettings), &ss); err != nil {
		return "", ""
	}
	security, _ := ss["security"].(string)
	switch security {
	case "tls":
		tlsSettings, _ := ss["tlsSettings"].(map[string]any)
		if tlsSettings != nil {
			serverName, _ := tlsSettings["serverName"].(string)
			if serverName != "" {
				return "SNI", serverName
			}
		}
	case "reality":
		realitySettings, _ := ss["realitySettings"].(map[string]any)
		if realitySettings != nil {
			serverNames, _ := realitySettings["serverNames"].([]any)
			if len(serverNames) > 0 {
				if sni, ok := serverNames[0].(string); ok && sni != "" {
					return "SNI", sni
				}
			}
		}
	case "none":
		network, _ := ss["network"].(string)
		var settingsKey string
		switch network {
		case "xhttp":
			settingsKey = "xhttpSettings"
		case "ws":
			settingsKey = "wsSettings"
		case "httpupgrade":
			settingsKey = "httpupgradeSettings"
		default:
			return "", ""
		}
		netSettings, _ := ss[settingsKey].(map[string]any)
		if netSettings != nil {
			path, _ := netSettings["path"].(string)
			if path != "" {
				return "Path", path
			}
		}
	}
	return "", ""
}

type portConflictDetail struct {
	InboundID  int
	Remark     string
	Tag        string
	Listen     string
	Port       int
	Transports transportBits
	// RoutingKind/Value are set for shared-port conflicts to render a
	// SNI/Path-specific message instead of the generic transport one.
	RoutingKind  string
	RoutingValue string
}

// String renders the detail as a single-line, user-facing summary.
func (d *portConflictDetail) String() string {
	name := d.Remark
	if name == "" {
		name = d.Tag
	}
	if name == "" {
		name = fmt.Sprintf("#%d", d.InboundID)
	} else {
		name = fmt.Sprintf("'%s' (#%d)", name, d.InboundID)
	}
	if d.RoutingKind != "" {
		return fmt.Sprintf("%s %q already used on shared port %d by inbound %s",
			d.RoutingKind, d.RoutingValue, d.Port, name)
	}
	listen := d.Listen
	if isAnyListen(listen) {
		listen = "*"
	}
	return fmt.Sprintf("port %d (%s) already used by inbound %s on %s",
		d.Port, transportTagSuffix(d.Transports), name, listen)
}

func (s *InboundService) checkPortConflict(inbound *model.Inbound, ignoreId int) (*portConflictDetail, error) {
	db := database.GetDB()

	if !inbound.SharedPort {
		var candidates []*model.Inbound
		q := db.Model(model.Inbound{}).Where("port = ?", inbound.Port)
		if ignoreId > 0 {
			q = q.Where("id != ?", ignoreId)
		}
		if err := q.Find(&candidates).Error; err != nil {
			return nil, err
		}

		newBits := inboundTransports(inbound.Protocol, inbound.StreamSettings, inbound.Settings)
		for _, c := range candidates {
			if !sameNode(c.NodeID, inbound.NodeID) {
				continue
			}
			if !listenOverlaps(c.Listen, inbound.Listen) {
				continue
			}
			existingBits := inboundTransports(c.Protocol, c.StreamSettings, c.Settings)
			shared := existingBits & newBits
			if shared == 0 {
				continue
			}
			return &portConflictDetail{
				InboundID:  c.Id,
				Remark:     c.Remark,
				Tag:        c.Tag,
				Listen:     c.Listen,
				Port:       c.Port,
				Transports: shared,
			}, nil
		}
		return nil, nil
	}

	// SharedPort: match on the same public Port among other SharedPort inbounds,
	// disambiguate by SNI or Path routing identifier.
	var candidates []*model.Inbound
	q := db.Model(model.Inbound{}).Where("port = ? AND shared_port = ?", inbound.Port, true)
	if ignoreId > 0 {
		q = q.Where("id != ?", ignoreId)
	}
	if err := q.Find(&candidates).Error; err != nil {
		return nil, err
	}

	newKind, newValue := inboundRoutingIdentifier(inbound.Protocol, inbound.StreamSettings, inbound.Settings)
	for _, c := range candidates {
		if !sameNode(c.NodeID, inbound.NodeID) {
			continue
		}
		cKind, cValue := inboundRoutingIdentifier(c.Protocol, c.StreamSettings, c.Settings)
		// Conflict when either identifier is empty (can't disambiguate)
		// or both identifiers match.
		conflict := false
		if newValue == "" || cValue == "" {
			conflict = true
		} else if newKind == "SNI" && cKind == "SNI" && strings.EqualFold(newValue, cValue) {
			conflict = true
		} else if newKind == "Path" && cKind == "Path" && newValue == cValue {
			conflict = true
		}
		if conflict {
			return &portConflictDetail{
				InboundID:    c.Id,
				Remark:       c.Remark,
				Tag:          c.Tag,
				Port:         c.Port,
				RoutingKind:  newKind,
				RoutingValue: newValue,
			}, nil
		}
	}
	return nil, nil
}

func sameNode(a, b *int) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

// resolveListenPort ensures inbound.ListenPort is set to a valid, non-conflicting
// internal port. For non-shared inbounds, it is simply set equal to the public Port.
// For shared inbounds, it scans an internal range for a free port.
func (s *InboundService) resolveListenPort(inbound *model.Inbound, ignoreId int) error {
	if !inbound.SharedPort {
		inbound.ListenPort = inbound.Port
		return nil
	}

	// Shared-port inbounds must never bind a public interface directly;
	// nginx will be the only public-facing listener for them.
	inbound.Listen = "127.0.0.1"

	// If ListenPort is 0 (e.g. API didn't carry it), try to reuse the
	// existing value from the database so editing doesn't reshuffle.
	// Only reuse if it's a genuinely distinct internal port — skip if
	// it equals the public Port, which means the inbound was never
	// properly assigned an internal port (e.g. first toggle from
	// SharedPort=false to true, where ListenPort == Port by default).
	if inbound.ListenPort == 0 && ignoreId > 0 {
		db := database.GetDB()
		var existing model.Inbound
		if err := db.Model(model.Inbound{}).Where("id = ?", ignoreId).Select("listen_port").First(&existing).Error; err == nil && existing.ListenPort != 0 && existing.ListenPort != inbound.Port {
			inbound.ListenPort = existing.ListenPort
		}
	}

	// If ListenPort is already set and free, keep it so editing an existing
	// shared-port inbound doesn't needlessly reshuffle its internal port.
	if inbound.ListenPort != 0 {
		db := database.GetDB()
		var count int64
		if err := db.Model(model.Inbound{}).Where("listen_port = ? AND id != ?", inbound.ListenPort, ignoreId).Count(&count).Error; err != nil {
			return err
		}
		if count == 0 {
			return nil
		}
	}

	// Allocate from the internal range.
	db := database.GetDB()
	for port := 20000; port <= 39999; port++ {
		var count int64
		if err := db.Model(model.Inbound{}).Where("listen_port = ?", port).Count(&count).Error; err != nil {
			return err
		}
		if count == 0 {
			inbound.ListenPort = port
			return nil
		}
	}
	return common.NewError("could not find a free internal port in range 20000-39999")
}

func baseInboundTag(port int, identifier string) string {
	base := fmt.Sprintf("in-%v", port)
	if identifier != "" {
		base += "-" + identifier
	}
	return base
}

func transportTagSuffix(b transportBits) string {
	switch b {
	case transportTCP:
		return "tcp"
	case transportUDP:
		return "udp"
	case transportTCP | transportUDP:
		return "tcpudp"
	}
	return "any"
}

// nodeTagPrefix scopes a tag to one remote node so the same listen+port
// can live on the central panel and on a node without bumping the global
// UNIQUE(inbounds.tag) constraint. nil → "" (local panel).
func nodeTagPrefix(nodeID *int) string {
	if nodeID == nil {
		return ""
	}
	return fmt.Sprintf("n%d-", *nodeID)
}

func composeInboundTag(port int, nodeID *int, bits transportBits, identifier string) string {
	return nodeTagPrefix(nodeID) + baseInboundTag(port, identifier) + "-" + transportTagSuffix(bits)
}

func isAutoGeneratedTag(tag string, port int, nodeID *int, bits transportBits, identifier string) bool {
	base := composeInboundTag(port, nodeID, bits, identifier)
	if tag == base {
		return true
	}
	suffix, ok := strings.CutPrefix(tag, base+"-")
	if !ok || suffix == "" {
		return false
	}
	for _, r := range suffix {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (s *InboundService) generateInboundTag(inbound *model.Inbound, ignoreId int) (string, error) {
	bits := inboundTransports(inbound.Protocol, inbound.StreamSettings, inbound.Settings)
	var identifier string
	if inbound.SharedPort {
		if _, value := inboundRoutingIdentifier(inbound.Protocol, inbound.StreamSettings, inbound.Settings); value != "" {
			identifier = sanitizeIdentifier(value)
		}
	}
	candidate := composeInboundTag(inbound.Port, inbound.NodeID, bits, identifier)
	exists, err := s.tagExists(candidate, ignoreId)
	if err != nil {
		return "", err
	}
	if !exists {
		return candidate, nil
	}

	for i := 2; i < 100; i++ {
		c := fmt.Sprintf("%s-%d", candidate, i)
		exists, err = s.tagExists(c, ignoreId)
		if err != nil {
			return "", err
		}
		if !exists {
			return c, nil
		}
	}
	return "", common.NewError("could not pick a unique inbound tag for port:", inbound.Port)
}

func (s *InboundService) resolveInboundTag(inbound *model.Inbound, ignoreId int) (string, error) {
	if inbound.Tag != "" {
		taken, err := s.tagExists(inbound.Tag, ignoreId)
		if err != nil {
			return "", err
		}
		if !taken {
			return inbound.Tag, nil
		}
	}
	return s.generateInboundTag(inbound, ignoreId)
}

func (s *InboundService) tagExists(tag string, ignoreId int) (bool, error) {
	db := database.GetDB()
	q := db.Model(model.Inbound{}).Where("tag = ?", tag)
	if ignoreId > 0 {
		q = q.Where("id != ?", ignoreId)
	}
	var count int64
	if err := q.Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}
