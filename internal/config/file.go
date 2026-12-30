package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultConfigPath is the default path for optional Setup Wizard persistence.
const DefaultConfigPath = "/config/config.json"

// SavedConfig is the JSON schema written by the Setup Wizard and loaded as a
// fallback behind explicit environment variables on daemon startup.
type SavedConfig struct {
	PIAUsername     string   `json:"pia_username"`
	PIAPassword     string   `json:"pia_password"`
	PIARegions      []string `json:"pia_regions"`
	PIADNS          string   `json:"pia_dns,omitempty"`
	UniFiURL        string   `json:"unifi_url"`
	UniFiAPIKey     string   `json:"unifi_api_key"`
	UniFiSite       string   `json:"unifi_site,omitempty"`
	UniFiVPNClient  string   `json:"unifi_vpn_client"`
	UniFiCertSHA256 string   `json:"unifi_cert_sha256,omitempty"`
	UniFiSelfHosted bool     `json:"unifi_self_hosted,omitempty"`
	NotifyURL       string   `json:"notify_url,omitempty"`
	NotifyFormat    string   `json:"notify_format,omitempty"`
}

// LoadSavedConfig reads a saved configuration file using readFile.
// Missing files return (zero, false, nil) without error.
func LoadSavedConfig(path string, readFile func(string) ([]byte, error)) (SavedConfig, bool, error) {
	if strings.TrimSpace(path) == "" {
		return SavedConfig{}, false, nil
	}
	if readFile == nil {
		readFile = os.ReadFile
	}
	raw, err := readFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SavedConfig{}, false, nil
		}
		return SavedConfig{}, false, fmt.Errorf("read config file %q: %w", path, err)
	}
	var sc SavedConfig
	if err := json.Unmarshal(raw, &sc); err != nil {
		return SavedConfig{}, false, fmt.Errorf("parse config file %q: %w", path, err)
	}
	return sc, true, nil
}

// ValidateSavedConfig validates sc through the standard LoadFrom(ModeDaemon, ...)
// pipeline layered behind baseEnv (explicit env vars always take precedence).
func ValidateSavedConfig(sc SavedConfig, baseEnv func(string) string) (Config, error) {
	if baseEnv == nil {
		baseEnv = os.Getenv
	}
	return LoadFrom(ModeDaemon, envWithSavedFallback(baseEnv, sc), os.ReadFile)
}

func envWithSavedFallback(base func(string) string, sc SavedConfig) func(string) string {
	return func(key string) string {
		if v := base(key); v != "" {
			return v
		}
		switch key {
		case "PIA_USERNAME":
			if base("PIA_USERNAME_FILE") != "" {
				return ""
			}
			return sc.PIAUsername
		case "PIA_PASSWORD":
			if base("PIA_PASSWORD_FILE") != "" {
				return ""
			}
			return sc.PIAPassword
		case "PIA_REGION":
			return strings.Join(sc.PIARegions, ",")
		case "PIA_DNS":
			return sc.PIADNS
		case "UNIFI_URL":
			return sc.UniFiURL
		case "UNIFI_API_KEY":
			if base("UNIFI_API_KEY_FILE") != "" {
				return ""
			}
			return sc.UniFiAPIKey
		case "UNIFI_SITE":
			return sc.UniFiSite
		case "UNIFI_VPN_CLIENT":
			return sc.UniFiVPNClient
		case "UNIFI_CERT_SHA256":
			return sc.UniFiCertSHA256
		case "UNIFI_SELF_HOSTED":
			if sc.UniFiSelfHosted {
				return "true"
			}
			return ""
		case "NOTIFY_URL":
			if base("NOTIFY_URL_FILE") != "" {
				return ""
			}
			return sc.NotifyURL
		case "NOTIFY_FORMAT":
			return sc.NotifyFormat
		default:
			return ""
		}
	}
}

// CanWriteConfig probes whether path's directory exists and accepts new files.
// It returns false cleanly under --read-only filesystems or unmounted volumes.
func CanWriteConfig(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	f, err := os.CreateTemp(dir, ".write-check-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// SaveConfig validates sc and writes it atomically to path with mode 0600.
func SaveConfig(path string, sc SavedConfig) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("config file path is required")
	}
	if _, err := ValidateSavedConfig(sc, func(string) string { return "" }); err != nil {
		return err
	}
	data, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config file: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace config file: %w", err)
	}
	cleanup = false
	return nil
}

// FormatEnvExport formats a copyable .env snippet with all secret fields
// replaced by placeholders so credentials are never echoed in UI output.
func FormatEnvExport(sc SavedConfig) string {
	site := strings.TrimSpace(sc.UniFiSite)
	if site == "" {
		site = DefaultUniFiSite
	}
	var b strings.Builder
	b.WriteString("# Paste your real secrets into the placeholder values before starting.\n")
	writeEnvLine(&b, "UNIFI_URL", strings.TrimSpace(sc.UniFiURL))
	writeEnvLine(&b, "UNIFI_API_KEY", "<your-unifi-api-key>")
	writeEnvLine(&b, "UNIFI_SITE", site)
	writeEnvLine(&b, "UNIFI_SELF_HOSTED", strconv.FormatBool(sc.UniFiSelfHosted))
	if fp := strings.TrimSpace(sc.UniFiCertSHA256); fp != "" {
		writeEnvLine(&b, "UNIFI_CERT_SHA256", fp)
	}
	writeEnvLine(&b, "UNIFI_VPN_CLIENT", strings.TrimSpace(sc.UniFiVPNClient))
	writeEnvLine(&b, "PIA_USERNAME", strings.TrimSpace(sc.PIAUsername))
	writeEnvLine(&b, "PIA_PASSWORD", "<your-pia-password>")
	writeEnvLine(&b, "PIA_REGION", strings.Join(sc.PIARegions, ","))
	if dns := strings.TrimSpace(sc.PIADNS); dns != "" {
		writeEnvLine(&b, "PIA_DNS", dns)
	}
	if strings.TrimSpace(sc.NotifyURL) != "" {
		writeEnvLine(&b, "NOTIFY_URL", "<your-webhook-url>")
	}
	if nf := strings.TrimSpace(sc.NotifyFormat); nf != "" && nf != DefaultNotifyFormat {
		writeEnvLine(&b, "NOTIFY_FORMAT", nf)
	}
	return b.String()
}

// FormatComposeExport formats a copyable Compose snippet with all secret fields
// replaced by placeholders so credentials are never echoed in UI output.
func FormatComposeExport(sc SavedConfig) string {
	site := strings.TrimSpace(sc.UniFiSite)
	if site == "" {
		site = DefaultUniFiSite
	}
	var b strings.Builder
	b.WriteString("services:\n")
	b.WriteString("  pia-unifi-wg:\n")
	b.WriteString("    image: ghcr.io/mstrhakr/go-pia-unifi-wg:latest\n")
	b.WriteString("    container_name: pia-unifi-wg\n")
	b.WriteString("    ports:\n")
	b.WriteString("      - \"127.0.0.1:8080:8080\"\n")
	b.WriteString("    environment:\n")
	writeYAMLKV(&b, "UNIFI_URL", strings.TrimSpace(sc.UniFiURL))
	writeYAMLKV(&b, "UNIFI_API_KEY", "<your-unifi-api-key>")
	writeYAMLKV(&b, "UNIFI_SITE", site)
	writeYAMLKV(&b, "UNIFI_SELF_HOSTED", strconv.FormatBool(sc.UniFiSelfHosted))
	if fp := strings.TrimSpace(sc.UniFiCertSHA256); fp != "" {
		writeYAMLKV(&b, "UNIFI_CERT_SHA256", fp)
	}
	writeYAMLKV(&b, "UNIFI_VPN_CLIENT", strings.TrimSpace(sc.UniFiVPNClient))
	writeYAMLKV(&b, "PIA_USERNAME", strings.TrimSpace(sc.PIAUsername))
	writeYAMLKV(&b, "PIA_PASSWORD", "<your-pia-password>")
	writeYAMLKV(&b, "PIA_REGION", strings.Join(sc.PIARegions, ","))
	if dns := strings.TrimSpace(sc.PIADNS); dns != "" {
		writeYAMLKV(&b, "PIA_DNS", dns)
	}
	if strings.TrimSpace(sc.NotifyURL) != "" {
		writeYAMLKV(&b, "NOTIFY_URL", "<your-webhook-url>")
	}
	if nf := strings.TrimSpace(sc.NotifyFormat); nf != "" && nf != DefaultNotifyFormat {
		writeYAMLKV(&b, "NOTIFY_FORMAT", nf)
	}
	b.WriteString("    read_only: true\n")
	b.WriteString("    cap_drop:\n")
	b.WriteString("      - ALL\n")
	b.WriteString("    security_opt:\n")
	b.WriteString("      - no-new-privileges:true\n")
	b.WriteString("    restart: unless-stopped\n")
	return b.String()
}

func writeEnvLine(b *strings.Builder, key, val string) {
	if strings.ContainsAny(val, " \t#\"'\\$") {
		fmt.Fprintf(b, "%s=%q\n", key, val)
		return
	}
	fmt.Fprintf(b, "%s=%s\n", key, val)
}

func writeYAMLKV(b *strings.Builder, key, val string) {
	fmt.Fprintf(b, "      %s: %s\n", key, strconv.Quote(val))
}
