package unifi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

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
	ID          string
	Name        string
	Mode        string // "file" or "manual"
	Enabled     bool
	ExistingDNS string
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
		return nil, fmt.Errorf("no WireGuard VPN client matching %q found (no WireGuard VPN clients exist on this site)", selector)
	}
	return nil, fmt.Errorf("no WireGuard VPN client matching %q found; available: %s", selector, strings.Join(available, ", "))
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
		existingDNS, err := assessFileModeRow(row)
		if err != nil {
			return RowAssessment{}, err
		}
		assessment.ExistingDNS = existingDNS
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

	return assessment, nil
}

func assessFileModeRow(row map[string]any) (string, error) {
	conf := rowString(row, "wireguard_client_configuration_file")
	if strings.TrimSpace(conf) == "" {
		return "", errors.New("file-mode VPN client row has no wireguard_client_configuration_file")
	}
	parsed := pia.ParseConfig(conf)
	if parsed.Interface == nil {
		return "", errors.New("file-mode VPN client configuration has no [Interface] section")
	}
	privKey := parsed.Interface["privatekey"]
	if looksRedacted(privKey) {
		return "", errors.New("file-mode VPN client PrivateKey was returned masked; refusing to overwrite")
	}
	if !pia.IsBase64Key(privKey) {
		return "", errors.New("file-mode VPN client PrivateKey is not a valid WireGuard key")
	}
	if len(parsed.Peers) != 1 {
		return "", fmt.Errorf("file-mode VPN client has %d [Peer] sections; expected exactly 1", len(parsed.Peers))
	}
	if _, hasPSK := parsed.Peers[0]["presharedkey"]; hasPSK {
		return "", errors.New("file-mode VPN client uses PresharedKey, which refresh does not carry over")
	}
	if len(parsed.UnknownSections) > 0 {
		return "", fmt.Errorf("file-mode VPN client has unknown sections (%s)", strings.Join(parsed.UnknownSections, ", "))
	}

	if rawDNS := strings.TrimSpace(parsed.Interface["dns"]); rawDNS != "" {
		if valid, ok := cleanIPv4List(rawDNS); ok {
			return valid, nil
		}
	}
	return "", nil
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

	if assessment.Mode == "file" {
		next["ip_subnet"] = peer.PeerIP + "/32"
		next["wireguard_client_configuration_file"] = renderedConf
		if strings.TrimSpace(rowString(next, "wireguard_client_configuration_filename")) == "" {
			next["wireguard_client_configuration_filename"] = pia.ConfigFileName(regionID)
		}
		return next, describeChanges(entry, next), nil
	}

	next["x_wireguard_private_key"] = keys.PrivateKey
	next["wireguard_client_peer_public_key"] = peer.ServerKey
	next["wireguard_client_peer_ip"] = peer.ServerIP
	next["wireguard_client_peer_port"] = json.Number(fmt.Sprintf("%d", peer.ServerPort))
	next["ip_subnet"] = peer.PeerIP + "/32"

	if _, ok := entry["wireguard_public_key"]; ok {
		next["wireguard_public_key"] = keys.PublicKey
	}
	if _, ok := entry["wireguard_client_configuration_file"]; ok {
		next["wireguard_client_configuration_file"] = renderedConf
		if strings.TrimSpace(rowString(next, "wireguard_client_configuration_filename")) == "" {
			next["wireguard_client_configuration_filename"] = pia.ConfigFileName(regionID)
		}
	}

	return next, describeChanges(entry, next), nil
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

func describeChanges(before, after map[string]any) []string {
	keys := make([]string, 0, len(after))
	for k := range after {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var changes []string
	for _, k := range keys {
		bJSON, _ := json.Marshal(before[k])
		aJSON, _ := json.Marshal(after[k])
		if bytes.Equal(bJSON, aJSON) {
			continue
		}
		if secretFields[k] || strings.Contains(strings.ToLower(k), "key") {
			changes = append(changes, k+" (redacted)")
		} else {
			changes = append(changes, fmt.Sprintf("%s: %s -> %s", k, string(bJSON), string(aJSON)))
		}
	}
	return changes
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
