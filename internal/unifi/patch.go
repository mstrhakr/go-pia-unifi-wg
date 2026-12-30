package unifi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/pia"
)

var requiredManualFields = []string{
	"wireguard_client_peer_public_key",
	"wireguard_client_peer_ip",
	"wireguard_client_peer_port",
	"ip_subnet",
}

var secretFields = map[string]bool{
	"x_wireguard_private_key":             true,
	"wireguard_client_preshared_key":      true,
	"wireguard_client_configuration_file": true,
}

var echoCheckFields = []string{
	"ip_subnet",
	"wireguard_client_configuration_file",
	"wireguard_client_peer_public_key",
	"wireguard_client_peer_ip",
}

// RowAssessment summarizes how a UniFi WireGuard client row is structured and whether it is safe to update.
type RowAssessment struct {
	ID              string
	Name            string
	Mode            string // "file" or "manual"
	Enabled         bool
	ExistingDNS     string
	CurrentServerCN string
	CurrentEndpoint string
	CurrentPeerIP   string
	CurrentRegion   string
}

type fileModeMeta struct {
	dns      string
	serverCN string
	endpoint string
	peerIP   string
	region   string
}

// ErrClientNotFound is returned by FindWireGuardClient when no WireGuard VPN client matches the selector.
var ErrClientNotFound = errors.New("WireGuard VPN client not found")

// ValidateClientName trims and validates a UniFi WireGuard VPN client display name.
func ValidateClientName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("VPN client name is required")
	}
	if utf8.RuneCountInString(name) > 64 {
		return "", errors.New("VPN client name must be at most 64 characters")
	}
	if hasControlRune(name) {
		return "", errors.New("VPN client name must not contain control characters")
	}
	return name, nil
}

// NewFileModeWireGuardClient constructs a minimal file-mode networkconf payload
// populated with validated PIA WireGuard credentials for CreateNetwork.
func NewFileModeWireGuardClient(name, renderedConf, filename, peerIP string) (map[string]any, error) {
	cleanName, err := ValidateClientName(name)
	if err != nil {
		return nil, err
	}
	cleanIP := strings.TrimSpace(peerIP)
	if !pia.IsIPv4(cleanIP) {
		return nil, fmt.Errorf("invalid WireGuard peer IPv4 address %q", peerIP)
	}
	if _, err := assessFileModeRow(map[string]any{
		"wireguard_client_configuration_file": renderedConf,
	}); err != nil {
		return nil, fmt.Errorf("invalid WireGuard config: %w", err)
	}
	cleanFile := strings.TrimSpace(filename)
	if cleanFile == "" {
		cleanFile = pia.ConfigFileName("pia")
	}
	return map[string]any{
		"name":                                cleanName,
		"purpose":                             "vpn-client",
		"vpn_type":                            "wireguard-client",
		"wireguard_client_mode":               "file",
		"wireguard_client_configuration_file": renderedConf,
		"wireguard_client_configuration_filename": cleanFile,
		"ip_subnet": cleanIP + "/32",
		"enabled":   true,
	}, nil
}

// FindWireGuardClient locates a WireGuard VPN client row by exact _id or name.
func FindWireGuardClient(networks []map[string]any, selector string) (map[string]any, error) {
	var wgRows []map[string]any
	for _, row := range networks {
		if rowString(row, "purpose") == "vpn-client" && rowString(row, "vpn_type") == "wireguard-client" {
			wgRows = append(wgRows, row)
		}
	}
	for _, row := range wgRows {
		if rowString(row, "_id") == selector || rowString(row, "name") == selector {
			return row, nil
		}
	}
	for _, row := range networks {
		if rowString(row, "name") == selector || rowString(row, "_id") == selector {
			return nil, fmt.Errorf("%q exists in UniFi but is not a WireGuard VPN client (purpose=%q, vpn_type=%q)",
				selector, rowString(row, "purpose"), rowString(row, "vpn_type"))
		}
	}
	var available []string
	for _, row := range wgRows {
		available = append(available, fmt.Sprintf("%q (%s)", rowString(row, "name"), rowString(row, "_id")))
	}
	if len(available) == 0 {
		return nil, fmt.Errorf("%w: no client matching %q (no WireGuard VPN clients exist on this site)", ErrClientNotFound, selector)
	}
	return nil, fmt.Errorf("%w: no client matching %q; available: %s", ErrClientNotFound, selector, strings.Join(available, ", "))
}

// AssessRow verifies that a WireGuard VPN client row can be safely round-tripped without erasing secrets.
func AssessRow(row map[string]any) (RowAssessment, error) {
	id := rowString(row, "_id")
	if id == "" {
		return RowAssessment{}, errors.New("UniFi VPN client row is missing _id")
	}
	enabled, _ := row["enabled"].(bool)
	assessment := RowAssessment{
		ID:      id,
		Name:    rowString(row, "name"),
		Enabled: enabled,
	}

	if rowString(row, "wireguard_client_mode") == "file" {
		assessment.Mode = "file"
		meta, err := assessFileModeRow(row)
		if err != nil {
			return RowAssessment{}, err
		}
		assessment.ExistingDNS = meta.dns
		assessment.CurrentServerCN = meta.serverCN
		assessment.CurrentEndpoint = meta.endpoint
		assessment.CurrentPeerIP = meta.peerIP
		assessment.CurrentRegion = meta.region
		return assessment, nil
	}

	assessment.Mode = "manual"
	var missing []string
	for _, field := range requiredManualFields {
		if _, ok := row[field]; !ok {
			missing = append(missing, field)
		}
	}
	if len(missing) > 0 {
		return RowAssessment{}, fmt.Errorf("UniFi VPN client row missing required fields: %s", strings.Join(missing, ", "))
	}

	for field := range secretFields {
		if field == "x_wireguard_private_key" {
			continue // replaced outright on refresh
		}
		if looksRedacted(row[field]) {
			return RowAssessment{}, fmt.Errorf("UniFi returned %s masked on read; refusing to write row back", field)
		}
	}

	if pskEnabled, ok := row["wireguard_client_preshared_key_enabled"].(bool); ok && pskEnabled {
		if !pia.IsBase64Key(rowString(row, "wireguard_client_preshared_key")) {
			return RowAssessment{}, errors.New("VPN client uses a preshared key but UniFi did not return a valid key; refusing to overwrite")
		}
	}

	host := strings.TrimSpace(rowString(row, "wireguard_client_peer_ip"))
	if port, ok := rowPort(row, "wireguard_client_peer_port"); ok && (pia.IsIPv4(host) || pia.IsHostname(host)) {
		assessment.CurrentEndpoint = net.JoinHostPort(host, strconv.Itoa(port))
	}
	assessment.CurrentPeerIP = cleanPeerIP(rowString(row, "ip_subnet"))

	return assessment, nil
}

func assessFileModeRow(row map[string]any) (fileModeMeta, error) {
	conf := rowString(row, "wireguard_client_configuration_file")
	if strings.TrimSpace(conf) == "" {
		return fileModeMeta{}, errors.New("file-mode VPN client row has no wireguard_client_configuration_file")
	}
	parsed := pia.ParseConfig(conf)
	if parsed.Interface == nil {
		return fileModeMeta{}, errors.New("file-mode VPN client configuration has no [Interface] section")
	}
	privKey := parsed.Interface["privatekey"]
	if looksRedacted(privKey) {
		return fileModeMeta{}, errors.New("file-mode VPN client PrivateKey was returned masked; refusing to overwrite")
	}
	if !pia.IsBase64Key(privKey) {
		return fileModeMeta{}, errors.New("file-mode VPN client PrivateKey is not a valid WireGuard key")
	}
	if len(parsed.Peers) != 1 {
		return fileModeMeta{}, fmt.Errorf("file-mode VPN client has %d [Peer] sections; expected exactly 1", len(parsed.Peers))
	}
	if _, hasPSK := parsed.Peers[0]["presharedkey"]; hasPSK {
		return fileModeMeta{}, errors.New("file-mode VPN client uses PresharedKey, which refresh does not carry over")
	}
	if len(parsed.UnknownSections) > 0 {
		return fileModeMeta{}, fmt.Errorf("file-mode VPN client has unknown sections (%s)", strings.Join(parsed.UnknownSections, ", "))
	}

	region, serverCN := parseConfigHeaderComments(conf)
	meta := fileModeMeta{
		region:   region,
		serverCN: serverCN,
		endpoint: cleanEndpoint(parsed.Peers[0]["endpoint"]),
		peerIP:   cleanPeerIP(parsed.Interface["address"]),
	}
	if meta.peerIP == "" {
		meta.peerIP = cleanPeerIP(rowString(row, "ip_subnet"))
	}
	if rawDNS := strings.TrimSpace(parsed.Interface["dns"]); rawDNS != "" {
		if valid, ok := cleanIPv4List(rawDNS); ok {
			meta.dns = valid
		}
	}
	return meta, nil
}

// PatchRow deep-clones entry and updates only the fields affected by a PIA WireGuard rotation.
// It returns the patched row and a redacted list of changed field descriptions.
func PatchRow(entry map[string]any, keys pia.KeyPair, peer pia.AddKeyResult, renderedConf, regionID string) (map[string]any, []string, error) {
	assessment, err := AssessRow(entry)
	if err != nil {
		return nil, nil, err
	}
	next, err := cloneMap(entry)
	if err != nil {
		return nil, nil, err
	}

	var changes []string
	if assessment.Mode == "file" {
		newSubnet := peer.PeerIP + "/32"
		changes = appendValueChange(changes, entry, "ip_subnet", newSubnet)
		next["ip_subnet"] = newSubnet
		if rowString(entry, "wireguard_client_configuration_file") != renderedConf {
			changes = append(changes, "wireguard_client_configuration_file (redacted)")
		}
		next["wireguard_client_configuration_file"] = renderedConf
		if strings.TrimSpace(rowString(next, "wireguard_client_configuration_filename")) == "" {
			fileName := pia.ConfigFileName(regionID)
			changes = appendValueChange(changes, entry, "wireguard_client_configuration_filename", fileName)
			next["wireguard_client_configuration_filename"] = fileName
		}
		sort.Strings(changes)
		return next, changes, nil
	}

	if rowString(entry, "x_wireguard_private_key") != keys.PrivateKey {
		changes = append(changes, "x_wireguard_private_key (redacted)")
	}
	next["x_wireguard_private_key"] = keys.PrivateKey
	if rowString(entry, "wireguard_client_peer_public_key") != peer.ServerKey {
		changes = append(changes, "wireguard_client_peer_public_key (redacted)")
	}
	next["wireguard_client_peer_public_key"] = peer.ServerKey
	changes = appendValueChange(changes, entry, "wireguard_client_peer_ip", peer.ServerIP)
	next["wireguard_client_peer_ip"] = peer.ServerIP
	newPort := json.Number(fmt.Sprintf("%d", peer.ServerPort))
	changes = appendValueChange(changes, entry, "wireguard_client_peer_port", newPort)
	next["wireguard_client_peer_port"] = newPort
	newSubnet := peer.PeerIP + "/32"
	changes = appendValueChange(changes, entry, "ip_subnet", newSubnet)
	next["ip_subnet"] = newSubnet

	if _, ok := entry["wireguard_public_key"]; ok {
		if rowString(entry, "wireguard_public_key") != keys.PublicKey {
			changes = append(changes, "wireguard_public_key (redacted)")
		}
		next["wireguard_public_key"] = keys.PublicKey
	}
	if _, ok := entry["wireguard_client_configuration_file"]; ok {
		if rowString(entry, "wireguard_client_configuration_file") != renderedConf {
			changes = append(changes, "wireguard_client_configuration_file (redacted)")
		}
		next["wireguard_client_configuration_file"] = renderedConf
		if strings.TrimSpace(rowString(next, "wireguard_client_configuration_filename")) == "" {
			fileName := pia.ConfigFileName(regionID)
			changes = appendValueChange(changes, entry, "wireguard_client_configuration_filename", fileName)
			next["wireguard_client_configuration_filename"] = fileName
		}
	}

	sort.Strings(changes)
	return next, changes, nil
}

// VerifyEcho confirms that any critical fields echoed by UniFi match what we sent.
func VerifyEcho(sent, stored map[string]any) error {
	if stored == nil {
		return nil
	}
	var mismatched []string
	for _, field := range echoCheckFields {
		sv, sentOK := sent[field]
		tv, storedOK := stored[field]
		if !sentOK || !storedOK {
			continue
		}
		sb, _ := json.Marshal(sv)
		tb, _ := json.Marshal(tv)
		if !bytes.Equal(sb, tb) {
			mismatched = append(mismatched, field)
		}
	}
	if len(mismatched) > 0 {
		return fmt.Errorf("UniFi echo differed from sent values for: %s", strings.Join(mismatched, ", "))
	}
	return nil
}

// RedactRow produces a diagnostic summary of a networkconf row without exposing secrets.
func RedactRow(row map[string]any) map[string]any {
	out := make(map[string]any, len(row))
	for k, v := range row {
		lk := strings.ToLower(k)
		if secretFields[k] || strings.HasPrefix(lk, "x_") || strings.Contains(lk, "key") || strings.Contains(lk, "secret") || strings.Contains(lk, "password") || strings.Contains(lk, "token") || strings.Contains(lk, "psk") {
			out[k] = redactStatus(v)
			continue
		}
		out[k] = v
	}
	return out
}

func redactStatus(v any) string {
	s, ok := v.(string)
	if !ok {
		if v == nil {
			return "<absent>"
		}
		return "<present>"
	}
	if strings.TrimSpace(s) == "" {
		return "<blank>"
	}
	if looksRedacted(s) {
		return "<masked>"
	}
	return "<redacted>"
}

func appendValueChange(changes []string, before map[string]any, field string, after any) []string {
	bJSON, _ := json.Marshal(before[field])
	aJSON, _ := json.Marshal(after)
	if bytes.Equal(bJSON, aJSON) {
		return changes
	}
	return append(changes, fmt.Sprintf("%s: %s -> %s", field, string(bJSON), string(aJSON)))
}

func looksRedacted(v any) bool {
	s, ok := v.(string)
	if !ok || s == "" {
		return false
	}
	for _, r := range s {
		if r != '*' && r != '\u2022' && r != '.' && r != ' ' && r != '\t' {
			return false
		}
	}
	return true
}

func cleanIPv4List(raw string) (string, bool) {
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		s := strings.TrimSpace(p)
		ip := net.ParseIP(s)
		if ip == nil || ip.To4() == nil {
			return "", false
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return "", false
	}
	return strings.Join(out, ","), true
}

func cloneMap(src map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(src)
	if err != nil {
		return nil, err
	}
	var dst map[string]any
	if err := decodeUseNumber(raw, &dst); err != nil {
		return nil, err
	}
	return dst, nil
}

func rowString(row map[string]any, key string) string {
	s, _ := row[key].(string)
	return s
}

func parseConfigHeaderComments(conf string) (region, serverCN string) {
	const (
		regionPrefix = "# Private Internet Access - "
		serverPrefix = "# Server:"
	)
	for _, rawLine := range strings.Split(conf, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			break
		}
		if !strings.HasPrefix(line, "#") {
			continue
		}
		if region == "" && strings.HasPrefix(line, regionPrefix) {
			candidate := strings.TrimSpace(strings.TrimPrefix(line, regionPrefix))
			if candidate != "" && !hasControlRune(candidate) && utf8.RuneCountInString(candidate) <= 80 {
				region = candidate
			}
			continue
		}
		if serverCN == "" && strings.HasPrefix(line, serverPrefix) {
			candidate := strings.TrimSpace(strings.TrimPrefix(line, serverPrefix))
			if pia.IsHostname(candidate) {
				serverCN = candidate
			}
		}
	}
	return region, serverCN
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func cleanEndpoint(raw string) string {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	if !pia.IsIPv4(host) && !pia.IsHostname(host) {
		return ""
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !pia.IsValidPort(port) {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func cleanPeerIP(raw string) string {
	first := strings.TrimSpace(strings.Split(raw, ",")[0])
	if first == "" {
		return ""
	}
	if idx := strings.IndexByte(first, '/'); idx >= 0 {
		first = strings.TrimSpace(first[:idx])
	}
	if pia.IsIPv4(first) {
		return first
	}
	return ""
}

func rowPort(row map[string]any, key string) (int, bool) {
	v, ok := row[key]
	if !ok || v == nil {
		return 0, false
	}
	var port int
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		port = int(i)
	case int:
		port = n
	case int64:
		port = int(n)
	case float64:
		if n != float64(int(n)) {
			return 0, false
		}
		port = int(n)
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil {
			return 0, false
		}
		port = i
	default:
		return 0, false
	}
	if !pia.IsValidPort(port) {
		return 0, false
	}
	return port, true
}
