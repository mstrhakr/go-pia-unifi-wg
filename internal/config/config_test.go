package config

import (
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func mapFiles(m map[string]string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		v, ok := m[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(v), nil
	}
}

func baseDaemonEnv() map[string]string {
	return map[string]string{
		"PIA_USERNAME":     "p1234567",
		"PIA_PASSWORD":     "supersecret",
		"PIA_REGION":       "us_east, us_new_york",
		"UNIFI_URL":        "https://192.168.1.1/",
		"UNIFI_API_KEY":    "local-api-key",
		"UNIFI_VPN_CLIENT": "PIA WireGuard",
	}
}

func TestLoadServerOnly(t *testing.T) {
	t.Setenv("APP_ADDR", "127.0.0.1:9090")
	t.Setenv("APP_LOG_LEVEL", "debug")
	cfg, err := LoadServerOnly()
	if err != nil {
		t.Fatalf("LoadServerOnly() error = %v", err)
	}
	if cfg.Addr != "127.0.0.1:9090" {
		t.Fatalf("Addr = %q, want 127.0.0.1:9090", cfg.Addr)
	}
	if cfg.LogLevel != slog.LevelDebug {
		t.Fatalf("LogLevel = %v, want debug", cfg.LogLevel)
	}
}

func TestLoadDaemonDefaults(t *testing.T) {
	cfg, err := LoadFrom(ModeDaemon, mapEnv(baseDaemonEnv()), mapFiles(nil))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v", err)
	}
	if cfg.UniFiURL != "https://192.168.1.1" {
		t.Fatalf("UniFiURL = %q, want trailing slash trimmed", cfg.UniFiURL)
	}
	if len(cfg.PIARegions) != 2 || cfg.PIARegions[0] != "us_east" || cfg.PIARegions[1] != "us_new_york" {
		t.Fatalf("PIARegions = %#v", cfg.PIARegions)
	}
	if cfg.PIADNS != DefaultPIADNS || cfg.PIADNSExplicit {
		t.Fatalf("PIADNS = %q explicit=%v", cfg.PIADNS, cfg.PIADNSExplicit)
	}
	if cfg.UniFiSite != "default" {
		t.Fatalf("UniFiSite = %q", cfg.UniFiSite)
	}
	if cfg.HealthInterval != 2*time.Minute || cfg.FailureThreshold != 3 || cfg.RefreshInterval != 18*time.Hour {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadSecretsFromFiles(t *testing.T) {
	env := map[string]string{
		"PIA_USERNAME_FILE":  "/run/secrets/pia_user",
		"PIA_PASSWORD_FILE":  "/run/secrets/pia_pass",
		"UNIFI_API_KEY_FILE": "/run/secrets/unifi_key",
		"PIA_REGION":         "czech",
		"UNIFI_URL":          "https://192.168.1.1",
		"UNIFI_VPN_CLIENT":   "WG CZ",
	}
	files := map[string]string{
		"/run/secrets/pia_user":  "p9999999\n",
		"/run/secrets/pia_pass":  "filepass\r\n",
		"/run/secrets/unifi_key": "filekey\n",
	}
	cfg, err := LoadFrom(ModeDaemon, mapEnv(env), mapFiles(files))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v", err)
	}
	if cfg.PIAUsername != "p9999999" || cfg.PIAPassword != "filepass" || cfg.UniFiAPIKey != "filekey" {
		t.Fatalf("unexpected secrets loaded from files")
	}
}

func TestLoadDiagnoseOnlyNeedsUniFi(t *testing.T) {
	env := map[string]string{
		"UNIFI_URL":     "https://192.168.1.1",
		"UNIFI_API_KEY": "key",
	}
	if _, err := LoadFrom(ModeDiagnose, mapEnv(env), mapFiles(nil)); err != nil {
		t.Fatalf("ModeDiagnose should succeed with only UNIFI_URL and UNIFI_API_KEY: %v", err)
	}
}

func TestLoadValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		edit func(map[string]string)
		want string
	}{
		{"http url", func(e map[string]string) { e["UNIFI_URL"] = "http://192.168.1.1" }, "https://"},
		{"url creds", func(e map[string]string) { e["UNIFI_URL"] = "https://u:p@192.168.1.1" }, "credentials"},
		{"bad dns", func(e map[string]string) { e["PIA_DNS"] = "not-an-ip" }, "PIA_DNS"},
		{"bad site", func(e map[string]string) { e["UNIFI_SITE"] = "../bad" }, "UNIFI_SITE"},
		{"short health", func(e map[string]string) { e["HEALTH_INTERVAL"] = "5s" }, "HEALTH_INTERVAL"},
		{"short refresh", func(e map[string]string) { e["REFRESH_INTERVAL"] = "10m" }, "REFRESH_INTERVAL"},
		{"short stale", func(e map[string]string) { e["STALE_RX_THRESHOLD"] = "30s" }, "STALE_RX_THRESHOLD"},
		{"bad threshold", func(e map[string]string) { e["FAILURE_THRESHOLD"] = "0" }, "FAILURE_THRESHOLD"},
		{"short verify", func(e map[string]string) { e["ROTATE_VERIFY_TIMEOUT"] = "2s" }, "ROTATE_VERIFY_TIMEOUT"},
		{"negative verify", func(e map[string]string) { e["ROTATE_VERIFY_TIMEOUT"] = "-1s" }, "ROTATE_VERIFY_TIMEOUT"},
		{"invalid verify", func(e map[string]string) { e["ROTATE_VERIFY_TIMEOUT"] = "abc" }, "ROTATE_VERIFY_TIMEOUT"},
		{"bad notify url", func(e map[string]string) { e["NOTIFY_URL"] = "ftp://example.com/hook" }, "NOTIFY_URL"},
		{"bad notify format", func(e map[string]string) { e["NOTIFY_FORMAT"] = "slack" }, "NOTIFY_FORMAT"},
		{"negative notify cooldown", func(e map[string]string) { e["NOTIFY_COOLDOWN"] = "-5m" }, "NOTIFY_COOLDOWN"},
		{"bad fingerprint", func(e map[string]string) { e["UNIFI_CERT_SHA256"] = "abc" }, "UNIFI_CERT_SHA256"},
		{"missing region", func(e map[string]string) { delete(e, "PIA_REGION") }, "PIA_REGION"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := baseDaemonEnv()
			tc.edit(env)
			_, err := LoadFrom(ModeDaemon, mapEnv(env), mapFiles(nil))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got err=%v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestLoadDaemonDemoAndStandby(t *testing.T) {
	demo, err := LoadDaemonFrom(mapEnv(map[string]string{"DEMO_MODE": "true", "APP_ADDR": "127.0.0.1:18080"}), mapFiles(nil))
	if err != nil {
		t.Fatalf("DEMO_MODE error = %v", err)
	}
	if !demo.DemoMode || !demo.IsConfigured() {
		t.Fatalf("expected demo configured state: %+v", demo)
	}
	if demo.RotateVerifyTimeout != 0 {
		t.Fatalf("expected DEMO_MODE RotateVerifyTimeout=0, got %s", demo.RotateVerifyTimeout)
	}

	standby, err := LoadDaemonFrom(mapEnv(map[string]string{}), mapFiles(nil))
	if err != nil {
		t.Fatalf("standby LoadDaemonFrom() error = %v", err)
	}
	if standby.IsConfigured() || len(standby.Missing) == 0 {
		t.Fatalf("expected unconfigured standby: %+v", standby)
	}
	if standby.RotateVerifyTimeout != DefaultRotateVerifyTimeout {
		t.Fatalf("expected standby RotateVerifyTimeout=%s, got %s", DefaultRotateVerifyTimeout, standby.RotateVerifyTimeout)
	}

	if _, err := LoadDaemonFrom(mapEnv(map[string]string{"UNIFI_URL": "https://192.168.1.1"}), mapFiles(nil)); err == nil {
		t.Fatal("expected error for partial daemon configuration")
	}
}

func TestRotateVerifyTimeoutConfig(t *testing.T) {
	env := baseDaemonEnv()
	cfg, err := LoadFrom(ModeDaemon, mapEnv(env), mapFiles(nil))
	if err != nil || cfg.RotateVerifyTimeout != DefaultRotateVerifyTimeout {
		t.Fatalf("default RotateVerifyTimeout = %s, err=%v", cfg.RotateVerifyTimeout, err)
	}

	env["ROTATE_VERIFY_TIMEOUT"] = "0s"
	cfg, err = LoadFrom(ModeDaemon, mapEnv(env), mapFiles(nil))
	if err != nil || cfg.RotateVerifyTimeout != 0 {
		t.Fatalf("disabled RotateVerifyTimeout = %s, err=%v", cfg.RotateVerifyTimeout, err)
	}

	env["ROTATE_VERIFY_TIMEOUT"] = "15s"
	cfg, err = LoadFrom(ModeDaemon, mapEnv(env), mapFiles(nil))
	if err != nil || cfg.RotateVerifyTimeout != 15*time.Second {
		t.Fatalf("custom RotateVerifyTimeout = %s, err=%v", cfg.RotateVerifyTimeout, err)
	}
}

func TestNotifyConfig(t *testing.T) {
	env := baseDaemonEnv()
	cfg, err := LoadFrom(ModeDaemon, mapEnv(env), mapFiles(nil))
	if err != nil || cfg.NotifyURL != "" || cfg.NotifyFormat != DefaultNotifyFormat || cfg.NotifyCooldown != DefaultNotifyCooldown {
		t.Fatalf("unexpected notify defaults: url=%q format=%q cooldown=%s err=%v", cfg.NotifyURL, cfg.NotifyFormat, cfg.NotifyCooldown, err)
	}

	env["NOTIFY_URL_FILE"] = "/run/secrets/notify_url"
	env["NOTIFY_FORMAT"] = "ntfy"
	env["NOTIFY_COOLDOWN"] = "0s"
	files := map[string]string{"/run/secrets/notify_url": "https://ntfy.sh/test-topic\n"}
	cfg, err = LoadFrom(ModeDaemon, mapEnv(env), mapFiles(files))
	if err != nil {
		t.Fatalf("LoadFrom() with NOTIFY_URL_FILE error = %v", err)
	}
	if cfg.NotifyURL != "https://ntfy.sh/test-topic" || cfg.NotifyFormat != "ntfy" || cfg.NotifyCooldown != 0 {
		t.Fatalf("unexpected notify config: url=%q format=%q cooldown=%s", cfg.NotifyURL, cfg.NotifyFormat, cfg.NotifyCooldown)
	}
}

func TestUniFiAutoCreateClientConfig(t *testing.T) {
	env := baseDaemonEnv()
	cfg, err := LoadFrom(ModeDaemon, mapEnv(env), mapFiles(nil))
	if err != nil {
		t.Fatalf("LoadFrom() default error = %v", err)
	}
	if cfg.UniFiAutoCreateClient {
		t.Fatal("expected UNIFI_AUTO_CREATE_CLIENT to default to false")
	}

	env["UNIFI_AUTO_CREATE_CLIENT"] = "true"
	cfg, err = LoadFrom(ModeDaemon, mapEnv(env), mapFiles(nil))
	if err != nil || !cfg.UniFiAutoCreateClient {
		t.Fatalf("expected UNIFI_AUTO_CREATE_CLIENT=true, got %v err=%v", cfg.UniFiAutoCreateClient, err)
	}

	env["UNIFI_AUTO_CREATE_CLIENT"] = "maybe"
	if _, err := LoadFrom(ModeDaemon, mapEnv(env), mapFiles(nil)); err == nil {
		t.Fatal("expected error for invalid UNIFI_AUTO_CREATE_CLIENT boolean")
	}
}
