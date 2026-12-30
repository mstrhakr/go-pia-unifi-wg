package pia

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
)

var (
	base64KeyPattern = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)
	safeFilePattern  = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	iniSectionRegexp = regexp.MustCompile(`^\[([^\]]+)\]$`)
	iniPairRegexp    = regexp.MustCompile(`^([A-Za-z]+)\s*=\s*(.*)$`)
	iniCommentRegexp = regexp.MustCompile(`[#;].*$`)
	labelRegexp      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$`)
)

// KeyPair holds base64-encoded WireGuard X25519 keys.
type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

// ParsedConfig captures the sections of a WireGuard .conf file for safety checks.
type ParsedConfig struct {
	Interface       map[string]string
	Peers           []map[string]string
	UnknownSections []string
}

// GenerateKeyPair creates a clamped Curve25519 keypair using Go's stdlib crypto/ecdh.
func GenerateKeyPair() (KeyPair, error) {
	return GenerateKeyPairFrom(rand.Reader)
}

// GenerateKeyPairFrom creates a clamped Curve25519 keypair from r (for deterministic tests).
func GenerateKeyPairFrom(r io.Reader) (KeyPair, error) {
	secret := make([]byte, 32)
	if _, err := io.ReadFull(r, secret); err != nil {
		return KeyPair{}, fmt.Errorf("read random bytes: %w", err)
	}
	// RFC 7748 §5 clamping for WireGuard keys.
	secret[0] &= 248
	secret[31] &= 127
	secret[31] |= 64

	priv, err := ecdh.X25519().NewPrivateKey(secret)
	if err != nil {
		return KeyPair{}, fmt.Errorf("derive X25519 private key: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// IsBase64Key reports whether s is a valid 32-byte base64-encoded WireGuard key.
func IsBase64Key(s string) bool {
	if !base64KeyPattern.MatchString(s) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(decoded) == 32
}

// IsIPv4 reports whether s is a canonical dotted-quad IPv4 address.
func IsIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && ip.String() == s
}

// IsValidPort reports whether port is in 1..65535.
func IsValidPort(port int) bool {
	return port >= 1 && port <= 65535
}

// IsHostname reports whether s is a syntactically valid DNS hostname.
func IsHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || !labelRegexp.MatchString(label) {
			return false
		}
	}
	return true
}

// BuildConfig renders a single-peer WireGuard configuration file.
func BuildConfig(keys KeyPair, peer AddKeyResult, dns, regionName string) string {
	return BuildConfigWithServer(keys, peer, dns, regionName, "")
}

// BuildConfigWithServer renders a single-peer WireGuard configuration file with an optional
// # Server: comment recording the PIA server common name for startup state hydration.
func BuildConfigWithServer(keys KeyPair, peer AddKeyResult, dns, regionName, serverCN string) string {
	var b strings.Builder
	if regionName != "" {
		b.WriteString("# Private Internet Access - ")
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(regionName, "\r", ""), "\n", " "))
		b.WriteByte('\n')
	}
	if cn := strings.TrimSpace(serverCN); cn != "" && IsHostname(cn) {
		b.WriteString("# Server: ")
		b.WriteString(cn)
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, `[Interface]
Address = %s/32
PrivateKey = %s
DNS = %s

[Peer]
PublicKey = %s
Endpoint = %s:%d
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`, peer.PeerIP, keys.PrivateKey, dns, peer.ServerKey, peer.ServerIP, peer.ServerPort)
	return b.String()
}

// ParseConfig parses a WireGuard INI-style configuration file.
func ParseConfig(text string) ParsedConfig {
	var parsed ParsedConfig
	var current map[string]string
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(iniCommentRegexp.ReplaceAllString(strings.TrimRight(rawLine, "\r"), ""))
		if line == "" {
			continue
		}
		if match := iniSectionRegexp.FindStringSubmatch(line); match != nil {
			name := strings.ToLower(strings.TrimSpace(match[1]))
			switch name {
			case "interface":
				if parsed.Interface == nil {
					parsed.Interface = make(map[string]string)
				}
				current = parsed.Interface
			case "peer":
				peer := make(map[string]string)
				parsed.Peers = append(parsed.Peers, peer)
				current = peer
			default:
				parsed.UnknownSections = append(parsed.UnknownSections, strings.TrimSpace(match[1]))
				current = nil
			}
			continue
		}
		if current != nil {
			if match := iniPairRegexp.FindStringSubmatch(line); match != nil {
				current[strings.ToLower(match[1])] = strings.TrimSpace(match[2])
			}
		}
	}
	return parsed
}

// ConfigFileName returns a safe filename for a PIA region configuration.
func ConfigFileName(regionID string) string {
	safe := strings.Trim(safeFilePattern.ReplaceAllString(regionID, "-"), "-")
	if len(safe) > 48 {
		safe = safe[:48]
	}
	if safe == "" {
		safe = "pia"
	}
	return "PIA-" + safe + ".conf"
}
