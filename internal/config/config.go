package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultAddr                = ":8080"
	DefaultPIADNS              = "10.0.0.243"
	DefaultUniFiSite           = "default"
	DefaultHealthInterval      = 2 * time.Minute
	DefaultFailureThreshold    = 3
	DefaultRefreshInterval     = 18 * time.Hour
	DefaultRotationCooldown    = 5 * time.Minute
	DefaultRotateVerifyTimeout = 25 * time.Second
	DefaultNotifyFormat        = "auto"
	DefaultNotifyCooldown      = 30 * time.Minute
	DefaultHTTPTimeout         = 20 * time.Second
)

// Mode determines which environment variables are required by Load.
type Mode int

const (
	ModeDaemon Mode = iota
	ModeOnce
	ModeDiagnose
)

var sitePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type Config struct {
	Addr                  string
	LogLevel              slog.Level
	PIAUsername           string
	PIAPassword           string
	PIARegions            []string
	PIADNS                string
	PIADNSExplicit        bool
	UniFiURL              string
	UniFiAPIKey           string
	UniFiSite             string
	UniFiVPNClient        string
	UniFiCACertPath       string
	UniFiCertSHA256       string
	UniFiSelfHosted       bool
	UniFiAutoCreateClient bool
	HealthInterval        time.Duration
	FailureThreshold      int
	RefreshInterval       time.Duration
	RotationCooldown      time.Duration
	RotateVerifyTimeout   time.Duration
	StaleRxThreshold      time.Duration
	SyncOnStartup         bool
	NotifyURL             string
	NotifyFormat          string
	NotifyCooldown        time.Duration
	HTTPTimeout           time.Duration
	ConfigFile            string
	DemoMode              bool
	DemoSetup             bool
	Missing               []string
}

// IsConfigured reports whether all required VPN and UniFi settings are present (or DemoMode is active).
func (c Config) IsConfigured() bool {
	return c.DemoMode || len(c.Missing) == 0
}

// LoadServerOnly loads only the HTTP address and log level (used by -healthcheck).
func LoadServerOnly() (Config, error) {
	return loadServer(os.Getenv)
}

// Load reads and validates configuration from process environment variables.
func Load(mode Mode) (Config, error) {
	return LoadFrom(mode, os.Getenv, os.ReadFile)
}

// LoadDaemon loads configuration for the long-running daemon. When DEMO_MODE=true,
// or when no PIA/UniFi credentials are set at all, it succeeds in demo or unconfigured
// standby mode so liveness probes and Playwright tests can run without live secrets.
// Partial or malformed configuration still returns an error.
func LoadDaemon() (Config, error) {
	return LoadDaemonFrom(os.Getenv, os.ReadFile)
}

// LoadDaemonFrom loads daemon configuration using injected env and file readers.
func LoadDaemonFrom(getenv func(string) string, readFile func(string) ([]byte, error)) (Config, error) {
	demo, err := parseBoolEnv(getenv, "DEMO_MODE", false)
	if err != nil {
		return Config{}, err
	}
	if demo {
		cfg, err := loadServer(getenv)
		if err != nil {
			return Config{}, err
		}
		cfg.DemoMode = true
		cfg.UniFiVPNClient = "PIA WireGuard (Demo)"
		cfg.PIARegions = []string{"us_east"}
		cfg.PIADNS = DefaultPIADNS
		cfg.UniFiSite = DefaultUniFiSite
		cfg.HealthInterval = 30 * time.Second
		cfg.FailureThreshold = DefaultFailureThreshold
		cfg.RefreshInterval = DefaultRefreshInterval
		cfg.RotationCooldown = DefaultRotationCooldown
		cfg.HTTPTimeout = DefaultHTTPTimeout
		return cfg, nil
	}

	configPath := strings.TrimSpace(getenv("CONFIG_FILE"))
	if configPath == "" {
		configPath = DefaultConfigPath
	}

	demoSetup, err := parseBoolEnv(getenv, "DEMO_SETUP", false)
	if err != nil {
		return Config{}, err
	}
	if demoSetup {
		standby, sErr := loadServer(getenv)
		if sErr != nil {
			return Config{}, sErr
		}
		standby.DemoSetup = true
		standby.ConfigFile = configPath
		standby.Missing = []string{
			"PIA_USERNAME", "PIA_PASSWORD", "PIA_REGION",
			"UNIFI_URL", "UNIFI_API_KEY", "UNIFI_VPN_CLIENT",
		}
		standby.FailureThreshold = DefaultFailureThreshold
		standby.HealthInterval = 30 * time.Second
		standby.RefreshInterval = DefaultRefreshInterval
		standby.RotationCooldown = DefaultRotationCooldown
		standby.RotateVerifyTimeout = 0
		standby.NotifyFormat = DefaultNotifyFormat
		standby.NotifyCooldown = DefaultNotifyCooldown
		standby.HTTPTimeout = DefaultHTTPTimeout
		return standby, nil
	}

	saved, hasSaved, err := LoadSavedConfig(configPath, readFile)
	if err != nil {
		return Config{}, err
	}
	effectiveGetenv := getenv
	if hasSaved {
		effectiveGetenv = envWithSavedFallback(getenv, saved)
	}

	cfg, err := LoadFrom(ModeDaemon, effectiveGetenv, readFile)
	if err == nil {
		cfg.ConfigFile = configPath
		return cfg, nil
	}

	// Only enter unconfigured standby when zero VPN/UniFi identifiers or secrets were provided.
	if !hasSaved &&
		getenv("UNIFI_URL") == "" &&
		getenv("UNIFI_API_KEY") == "" &&
		getenv("UNIFI_API_KEY_FILE") == "" &&
		getenv("UNIFI_VPN_CLIENT") == "" &&
		getenv("PIA_USERNAME") == "" &&
		getenv("PIA_USERNAME_FILE") == "" &&
		getenv("PIA_PASSWORD") == "" &&
		getenv("PIA_PASSWORD_FILE") == "" &&
		getenv("PIA_REGION") == "" {
		standby, sErr := loadServer(getenv)
		if sErr != nil {
			return Config{}, sErr
		}
		standby.ConfigFile = configPath
		standby.Missing = []string{
			"PIA_USERNAME", "PIA_PASSWORD", "PIA_REGION",
			"UNIFI_URL", "UNIFI_API_KEY", "UNIFI_VPN_CLIENT",
		}
		standby.FailureThreshold = DefaultFailureThreshold
		standby.HealthInterval = DefaultHealthInterval
		standby.RefreshInterval = DefaultRefreshInterval
		standby.RotationCooldown = DefaultRotationCooldown
		standby.RotateVerifyTimeout = DefaultRotateVerifyTimeout
		standby.NotifyFormat = DefaultNotifyFormat
		standby.NotifyCooldown = DefaultNotifyCooldown
		standby.HTTPTimeout = DefaultHTTPTimeout
		return standby, nil
	}

	return Config{}, err
}

// LoadFrom reads and validates configuration using injected env and file readers.
func LoadFrom(mode Mode, getenv func(string) string, readFile func(string) ([]byte, error)) (Config, error) {
	cfg, err := loadServer(getenv)
	if err != nil {
		return Config{}, err
	}

	cfg.PIAUsername, err = readSecret(getenv, readFile, "PIA_USERNAME")
	if err != nil {
		return Config{}, err
	}
	cfg.PIAPassword, err = readSecret(getenv, readFile, "PIA_PASSWORD")
	if err != nil {
		return Config{}, err
	}
	cfg.UniFiAPIKey, err = readSecret(getenv, readFile, "UNIFI_API_KEY")
	if err != nil {
		return Config{}, err
	}

	cfg.PIARegions = splitList(getenv("PIA_REGION"))
	if rawDNS := strings.TrimSpace(getenv("PIA_DNS")); rawDNS != "" {
		dnsList, err := validateDNSList(rawDNS)
		if err != nil {
			return Config{}, fmt.Errorf("invalid PIA_DNS: %w", err)
		}
		cfg.PIADNS = dnsList
		cfg.PIADNSExplicit = true
	} else {
		cfg.PIADNS = DefaultPIADNS
	}

	if rawURL := strings.TrimSpace(getenv("UNIFI_URL")); rawURL != "" {
		normalized, err := validateUniFiURL(rawURL)
		if err != nil {
			return Config{}, fmt.Errorf("invalid UNIFI_URL: %w", err)
		}
		cfg.UniFiURL = normalized
	}

	cfg.UniFiSite = DefaultUniFiSite
	if site := strings.TrimSpace(getenv("UNIFI_SITE")); site != "" {
		if !sitePattern.MatchString(site) {
			return Config{}, fmt.Errorf("invalid UNIFI_SITE: must match %s", sitePattern.String())
		}
		cfg.UniFiSite = site
	}

	cfg.UniFiVPNClient = strings.TrimSpace(getenv("UNIFI_VPN_CLIENT"))
	cfg.UniFiCACertPath = strings.TrimSpace(getenv("UNIFI_CA_CERT_PATH"))
	cfg.UniFiCertSHA256 = strings.TrimSpace(getenv("UNIFI_CERT_SHA256"))

	cfg.UniFiSelfHosted, err = parseBoolEnv(getenv, "UNIFI_SELF_HOSTED", false)
	if err != nil {
		return Config{}, err
	}
	cfg.UniFiAutoCreateClient, err = parseBoolEnv(getenv, "UNIFI_AUTO_CREATE_CLIENT", false)
	if err != nil {
		return Config{}, err
	}
	cfg.SyncOnStartup, err = parseBoolEnv(getenv, "SYNC_ON_STARTUP", false)
	if err != nil {
		return Config{}, err
	}

	cfg.HealthInterval, err = parseDurationEnv(getenv, "HEALTH_INTERVAL", DefaultHealthInterval, 15*time.Second)
	if err != nil {
		return Config{}, err
	}
	cfg.RefreshInterval, err = parseDurationEnv(getenv, "REFRESH_INTERVAL", DefaultRefreshInterval, 1*time.Hour)
	if err != nil {
		return Config{}, err
	}
	cfg.RotationCooldown, err = parseDurationEnv(getenv, "ROTATION_COOLDOWN", DefaultRotationCooldown, 10*time.Second)
	if err != nil {
		return Config{}, err
	}
	cfg.HTTPTimeout, err = parseDurationEnv(getenv, "HTTP_TIMEOUT", DefaultHTTPTimeout, 5*time.Second)
	if err != nil {
		return Config{}, err
	}

	cfg.RotateVerifyTimeout = DefaultRotateVerifyTimeout
	if rawVerify := strings.TrimSpace(getenv("ROTATE_VERIFY_TIMEOUT")); rawVerify != "" {
		d, err := time.ParseDuration(rawVerify)
		if err != nil {
			return Config{}, fmt.Errorf("invalid ROTATE_VERIFY_TIMEOUT: %w", err)
		}
		if d < 0 || (d > 0 && d < 5*time.Second) {
			return Config{}, fmt.Errorf("ROTATE_VERIFY_TIMEOUT must be 0 or >= 5s")
		}
		cfg.RotateVerifyTimeout = d
	}

	if rawStale := strings.TrimSpace(getenv("STALE_RX_THRESHOLD")); rawStale != "" {
		d, err := time.ParseDuration(rawStale)
		if err != nil {
			return Config{}, fmt.Errorf("invalid STALE_RX_THRESHOLD: %w", err)
		}
		if d < 0 {
			return Config{}, fmt.Errorf("STALE_RX_THRESHOLD must be 0 or >= 1m")
		}
		if d > 0 && d < time.Minute {
			return Config{}, fmt.Errorf("STALE_RX_THRESHOLD must be at least 1m when enabled")
		}
		cfg.StaleRxThreshold = d
	}

	cfg.NotifyURL, err = readSecret(getenv, readFile, "NOTIFY_URL")
	if err != nil {
		return Config{}, err
	}
	cfg.NotifyURL = strings.TrimSpace(cfg.NotifyURL)
	if cfg.NotifyURL != "" {
		u, err := url.Parse(cfg.NotifyURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return Config{}, fmt.Errorf("invalid NOTIFY_URL: must be an http:// or https:// URL")
		}
	}
	cfg.NotifyFormat = DefaultNotifyFormat
	if rawFmt := strings.ToLower(strings.TrimSpace(getenv("NOTIFY_FORMAT"))); rawFmt != "" {
		switch rawFmt {
		case "auto", "generic", "discord", "ntfy", "gotify", "pushover":
			cfg.NotifyFormat = rawFmt
		default:
			return Config{}, fmt.Errorf("invalid NOTIFY_FORMAT %q: expected auto, generic, discord, ntfy, gotify, or pushover", rawFmt)
		}
	}
	cfg.NotifyCooldown = DefaultNotifyCooldown
	if rawCooldown := strings.TrimSpace(getenv("NOTIFY_COOLDOWN")); rawCooldown != "" {
		d, err := time.ParseDuration(rawCooldown)
		if err != nil {
			return Config{}, fmt.Errorf("invalid NOTIFY_COOLDOWN: %w", err)
		}
		if d < 0 {
			return Config{}, fmt.Errorf("NOTIFY_COOLDOWN must be >= 0")
		}
		cfg.NotifyCooldown = d
	}

	cfg.FailureThreshold = DefaultFailureThreshold
	if rawThreshold := strings.TrimSpace(getenv("FAILURE_THRESHOLD")); rawThreshold != "" {
		n, err := strconv.Atoi(rawThreshold)
		if err != nil || n < 1 {
			return Config{}, fmt.Errorf("FAILURE_THRESHOLD must be an integer >= 1")
		}
		cfg.FailureThreshold = n
	}

	if cfg.UniFiCertSHA256 != "" {
		if _, err := normalizeFingerprint(cfg.UniFiCertSHA256); err != nil {
			return Config{}, fmt.Errorf("invalid UNIFI_CERT_SHA256: %w", err)
		}
	}

	// Required-field checks depend on mode.
	var missing []string
	if cfg.UniFiURL == "" {
		missing = append(missing, "UNIFI_URL")
	}
	if cfg.UniFiAPIKey == "" {
		missing = append(missing, "UNIFI_API_KEY (or UNIFI_API_KEY_FILE)")
	}
	if mode == ModeDaemon || mode == ModeOnce {
		if cfg.PIAUsername == "" {
			missing = append(missing, "PIA_USERNAME (or PIA_USERNAME_FILE)")
		}
		if cfg.PIAPassword == "" {
			missing = append(missing, "PIA_PASSWORD (or PIA_PASSWORD_FILE)")
		}
		if len(cfg.PIARegions) == 0 {
			missing = append(missing, "PIA_REGION")
		}
		if cfg.UniFiVPNClient == "" {
			missing = append(missing, "UNIFI_VPN_CLIENT")
		}
	}
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("missing required environment variables: %s", strings.Join(missing, ", "))
	}

	return cfg, nil
}

func loadServer(getenv func(string) string) (Config, error) {
	cfg := Config{Addr: DefaultAddr, LogLevel: slog.LevelInfo}
	if value := strings.TrimSpace(getenv("APP_ADDR")); value != "" {
		cfg.Addr = value
	}
	_, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return Config{}, fmt.Errorf("APP_ADDR must be host:port: %w", err)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return Config{}, fmt.Errorf("APP_ADDR port must be between 1 and 65535")
	}
	if value := strings.TrimSpace(getenv("APP_LOG_LEVEL")); value != "" {
		if err := cfg.LogLevel.UnmarshalText([]byte(value)); err != nil {
			return Config{}, fmt.Errorf("invalid APP_LOG_LEVEL: %w", err)
		}
	}
	return cfg, nil
}

func readSecret(getenv func(string) string, readFile func(string) ([]byte, error), name string) (string, error) {
	if value := getenv(name); value != "" {
		return value, nil
	}
	filePath := strings.TrimSpace(getenv(name + "_FILE"))
	if filePath == "" {
		return "", nil
	}
	data, err := readFile(filePath)
	if err != nil {
		return "", fmt.Errorf("failed to read %s_FILE: %w", name, err)
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), nil
}

func splitList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func ValidateDNSList(raw string) (string, error) {
	return validateDNSList(raw)
}

func ValidateUniFiURL(raw string) (string, error) {
	return validateUniFiURL(raw)
}

func ValidateSite(raw string) error {
	if !sitePattern.MatchString(raw) {
		return fmt.Errorf("must match %s", sitePattern.String())
	}
	return nil
}

func NormalizeFingerprint(raw string) (string, error) {
	return normalizeFingerprint(raw)
}

func validateDNSList(raw string) (string, error) {
	items := splitList(raw)
	if len(items) == 0 {
		return "", fmt.Errorf("must contain at least one IPv4 address")
	}
	for _, item := range items {
		ip := net.ParseIP(item)
		if ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("%q is not a valid IPv4 address", item)
		}
	}
	return strings.Join(items, ","), nil
}

func validateUniFiURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("must start with https://")
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("must include a host")
	}
	if u.User != nil {
		return "", fmt.Errorf("must not include credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("must not include a query string or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func parseBoolEnv(getenv func(string) string, name string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid %s: must be a boolean (true/false)", name)
	}
	return v, nil
}

func parseDurationEnv(getenv func(string) string, name string, fallback, min time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", name, err)
	}
	if d < min {
		return 0, fmt.Errorf("%s must be at least %s", name, min)
	}
	return d, nil
}

func normalizeFingerprint(raw string) (string, error) {
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""), " ", "")
	if len(clean) != 64 {
		return "", fmt.Errorf("expected 64 hex characters (SHA-256)")
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", fmt.Errorf("contains non-hex character")
		}
	}
	return strings.ToUpper(clean), nil
}
