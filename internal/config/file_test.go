package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func sampleSavedConfig() SavedConfig {
	return SavedConfig{
		PIAUsername:     "p1234567",
		PIAPassword:     "super-secret-pia-pass",
		PIARegions:      []string{"us_east", "ca_toronto"},
		PIADNS:          "10.0.0.243",
		UniFiURL:        "https://192.168.1.1",
		UniFiAPIKey:     "super-secret-unifi-key",
		UniFiSite:       "default",
		UniFiVPNClient:  "PIA WireGuard",
		UniFiCertSHA256: "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99",
		NotifyURL:       "https://ntfy.example/super-secret-topic",
		NotifyFormat:    "ntfy",
	}
}

func TestSaveAndLoadConfigAtomicMode0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	if !CanWriteConfig(path) {
		t.Fatalf("expected CanWriteConfig(%q) = true", path)
	}
	if CanWriteConfig(filepath.Join(dir, "does-not-exist", "config.json")) {
		t.Fatal("expected CanWriteConfig on missing dir = false")
	}

	sc := sampleSavedConfig()
	if err := SaveConfig(path, sc); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat saved config: %v", err)
	}
	if runtime.GOOS != "windows" {
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("config file mode = %o, want 0600", mode)
		}
	}

	env := map[string]string{"CONFIG_FILE": path}
	cfg, err := LoadDaemonFrom(func(k string) string { return env[k] }, os.ReadFile)
	if err != nil {
		t.Fatalf("LoadDaemonFrom failed: %v", err)
	}
	if !cfg.IsConfigured() {
		t.Fatal("expected configured config loaded from file")
	}
	if cfg.PIAUsername != sc.PIAUsername || cfg.PIAPassword != sc.PIAPassword || cfg.UniFiAPIKey != sc.UniFiAPIKey {
		t.Fatalf("unexpected credentials loaded: user=%q", cfg.PIAUsername)
	}
	if strings.Join(cfg.PIARegions, ",") != "us_east,ca_toronto" {
		t.Fatalf("regions = %v", cfg.PIARegions)
	}
	if cfg.NotifyURL != sc.NotifyURL || cfg.NotifyFormat != "ntfy" {
		t.Fatalf("notify mismatch: format=%q", cfg.NotifyFormat)
	}
}

func TestEnvOverridesSavedConfigIncludingFileSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	passFile := filepath.Join(dir, "pia_pass")
	if err := os.WriteFile(passFile, []byte("file-secret-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveConfig(path, sampleSavedConfig()); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"CONFIG_FILE":       path,
		"PIA_REGION":        "nl_amsterdam",
		"PIA_PASSWORD_FILE": passFile,
		"UNIFI_SITE":        "lab",
	}
	cfg, err := LoadDaemonFrom(func(k string) string { return env[k] }, os.ReadFile)
	if err != nil {
		t.Fatalf("LoadDaemonFrom failed: %v", err)
	}
	if cfg.PIAPassword != "file-secret-pass" {
		t.Fatalf("expected PIA_PASSWORD_FILE to override saved password, got %q", cfg.PIAPassword)
	}
	if strings.Join(cfg.PIARegions, ",") != "nl_amsterdam" {
		t.Fatalf("expected PIA_REGION override, got %v", cfg.PIARegions)
	}
	if cfg.UniFiSite != "lab" {
		t.Fatalf("expected UNIFI_SITE override, got %q", cfg.UniFiSite)
	}
}

func TestMalformedSavedConfigReturnsError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{bad json"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"CONFIG_FILE": path}
	if _, err := LoadDaemonFrom(func(k string) string { return env[k] }, os.ReadFile); err == nil {
		t.Fatal("expected error for malformed config.json")
	}
}

func TestDemoSetupModeReturnsUnconfiguredStandby(t *testing.T) {
	env := map[string]string{"DEMO_SETUP": "true", "CONFIG_FILE": "/tmp/custom.json"}
	cfg, err := LoadDaemonFrom(func(k string) string { return env[k] }, os.ReadFile)
	if err != nil {
		t.Fatalf("LoadDaemonFrom failed: %v", err)
	}
	if !cfg.DemoSetup || cfg.IsConfigured() {
		t.Fatalf("expected unconfigured demo setup mode, got DemoSetup=%v Configured=%v", cfg.DemoSetup, cfg.IsConfigured())
	}
	if cfg.ConfigFile != "/tmp/custom.json" {
		t.Fatalf("ConfigFile = %q", cfg.ConfigFile)
	}
}

func TestFormatExportsRedactAllSecrets(t *testing.T) {
	sc := sampleSavedConfig()
	envOut := FormatEnvExport(sc)
	composeOut := FormatComposeExport(sc)

	for _, secret := range []string{sc.PIAPassword, sc.UniFiAPIKey, sc.NotifyURL} {
		if strings.Contains(envOut, secret) {
			t.Fatalf("env export leaked secret %q:\n%s", secret, envOut)
		}
		if strings.Contains(composeOut, secret) {
			t.Fatalf("compose export leaked secret %q:\n%s", secret, composeOut)
		}
	}
	for _, want := range []string{
		"UNIFI_URL=https://192.168.1.1",
		"UNIFI_API_KEY=<your-unifi-api-key>",
		"UNIFI_VPN_CLIENT=\"PIA WireGuard\"",
		"PIA_USERNAME=p1234567",
		"PIA_PASSWORD=<your-pia-password>",
		"PIA_REGION=us_east,ca_toronto",
		"NOTIFY_URL=<your-webhook-url>",
		"NOTIFY_FORMAT=ntfy",
	} {
		if !strings.Contains(envOut, want) {
			t.Fatalf("env export missing %q:\n%s", want, envOut)
		}
	}
	for _, want := range []string{
		`UNIFI_URL: "https://192.168.1.1"`,
		`UNIFI_API_KEY: "<your-unifi-api-key>"`,
		`PIA_PASSWORD: "<your-pia-password>"`,
		`NOTIFY_URL: "<your-webhook-url>"`,
		"read_only: true",
	} {
		if !strings.Contains(composeOut, want) {
			t.Fatalf("compose export missing %q:\n%s", want, composeOut)
		}
	}
}
