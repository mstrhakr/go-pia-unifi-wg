package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/config"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/unifi"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/watchdog"
)

func postForm(h http.Handler, path string, form url.Values, htmx bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+path, strings.NewReader(form.Encode()))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if htmx {
		req.Header.Set("HX-Request", "true")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSetupWizardFullFlowAndLockout(t *testing.T) {
	// Real self-signed TLS server to exercise ProbeCertificate + pinned unifi.NewClient.
	var unifiServer *httptest.Server
	unifiServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "secret-unifi-api-key-999" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/proxy/network/integration/v1/info":
			_ = json.NewEncoder(w).Encode(map[string]string{"applicationVersion": "9.2.1"})
		case "/proxy/network/api/s/default/rest/networkconf":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta": map[string]string{"rc": "ok"},
				"data": []map[string]any{{
					"_id":                   "wg-1",
					"name":                  "PIA Home",
					"purpose":               "vpn-client",
					"vpn_type":              "wireguard-client",
					"wireguard_client_mode": "file",
					"enabled":               true,
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer unifiServer.Close()

	configured := false
	var saved config.SavedConfig
	backend := &SetupBackend{
		ConfigPath:   "/config/config.json",
		IsConfigured: func() bool { return configured },
		CanPersist:   func() bool { return true },
		ProbeCert: func(ctx context.Context, rawURL string) (*CertSummary, error) {
			info, err := unifi.ProbeCertificate(ctx, rawURL, 5*time.Second)
			if err != nil {
				return nil, err
			}
			return &CertSummary{
				Subject:     info.Subject,
				Issuer:      info.Issuer,
				SelfSigned:  info.SelfSigned,
				IsCA:        info.IsCA,
				DNSNames:    info.DNSNames,
				IPAddresses: info.IPAddresses,
				NotBefore:   info.NotBefore.UTC().Format(time.RFC3339),
				NotAfter:    info.NotAfter.UTC().Format(time.RFC3339),
				SHA256:      info.SHA256,
			}, nil
		},
		VerifyUniFi: func(ctx context.Context, rawURL, site string, selfHosted bool, certSHA256, apiKey string) (*UniFiVerifyResult, error) {
			c, err := unifi.NewClient(unifi.Options{
				BaseURL:    rawURL,
				APIKey:     apiKey,
				Site:       site,
				SelfHosted: selfHosted,
				CertSHA256: certSHA256,
				Timeout:    5 * time.Second,
			})
			if err != nil {
				return nil, err
			}
			ver, err := c.Info(ctx)
			if err != nil {
				return nil, err
			}
			return &UniFiVerifyResult{
				ApplicationVersion: ver,
				Clients:            []UniFiClientOption{{ID: "wg-1", Name: "PIA Home", Mode: "file", Enabled: true}},
			}, nil
		},
		VerifyPIA: func(ctx context.Context, username, password string) ([]RegionOption, error) {
			if username != "p1234567" || password != "secret-pia-password-888" {
				t.Fatalf("unexpected PIA credentials passed to VerifyPIA")
			}
			return []RegionOption{
				{ID: "us_east", Name: "US East", Country: "US", ServerCount: 10},
				{ID: "ca_toronto", Name: "CA Toronto", Country: "CA", PortForward: true, ServerCount: 6},
			}, nil
		},
		SaveAndActivate: func(ctx context.Context, sc config.SavedConfig) error {
			saved = sc
			configured = true
			return nil
		},
	}

	h := HandlerWithSetup(func() watchdog.Snapshot {
		if !configured {
			return watchdog.Snapshot{TunnelStatus: "UNCONFIGURED"}
		}
		return sampleSnapshot()
	}, nil, backend)

	const (
		secretKey    = "secret-unifi-api-key-999"
		secretPass   = "secret-pia-password-888"
		secretNotify = "https://ntfy.example/secret-topic-777"
	)

	assertNoSecrets := func(body string) {
		t.Helper()
		for _, s := range []string{secretKey, secretPass, secretNotify} {
			if strings.Contains(body, s) {
				t.Fatalf("response leaked secret %q", s)
			}
		}
	}

	// GET / renders setup wizard and /healthz reports configured=false.
	rootRec := httptest.NewRecorder()
	h.ServeHTTP(rootRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rootRec.Code != http.StatusOK || !strings.Contains(rootRec.Body.String(), "Step 1: Connect to UniFi") {
		t.Fatalf("expected setup wizard on GET /, got %d", rootRec.Code)
	}
	hzRec := httptest.NewRecorder()
	h.ServeHTTP(hzRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if !strings.Contains(hzRec.Body.String(), `"configured":false`) {
		t.Fatalf("expected configured:false on /healthz, got %s", hzRec.Body.String())
	}

	// Probe TLS cert.
	probeRec := postForm(h, "/setup/unifi/probe", url.Values{
		"unifi_url":  {unifiServer.URL},
		"unifi_site": {"default"},
	}, true)
	if probeRec.Code != http.StatusOK || !strings.Contains(probeRec.Body.String(), "Probed TLS Certificate") {
		t.Fatalf("probe failed: code=%d body=%s", probeRec.Code, probeRec.Body.String())
	}

	// Verify without confirm_cert must stay on Step 1.
	unconfirmedRec := postForm(h, "/setup/unifi/verify", url.Values{
		"unifi_url":     {unifiServer.URL},
		"unifi_site":    {"default"},
		"unifi_api_key": {secretKey},
	}, true)
	if !strings.Contains(unconfirmedRec.Body.String(), "Confirm that the probed self-signed TLS certificate") {
		t.Fatalf("expected self-signed confirmation error, got %s", unconfirmedRec.Body.String())
	}
	assertNoSecrets(unconfirmedRec.Body.String())

	// Confirm cert and verify UniFi (advances to Step 2).
	verifyRec := postForm(h, "/setup/unifi/verify", url.Values{
		"unifi_url":     {unifiServer.URL},
		"unifi_site":    {"default"},
		"confirm_cert":  {"true"},
		"unifi_api_key": {secretKey},
	}, true)
	if verifyRec.Code != http.StatusOK || !strings.Contains(verifyRec.Body.String(), "Step 2: Verify PIA Account") {
		t.Fatalf("unifi verify failed: code=%d body=%s", verifyRec.Code, verifyRec.Body.String())
	}
	assertNoSecrets(verifyRec.Body.String())

	// Verify PIA and load regions.
	piaRec := postForm(h, "/setup/pia/verify", url.Values{
		"pia_username": {"p1234567"},
		"pia_password": {secretPass},
	}, true)
	if piaRec.Code != http.StatusOK || !strings.Contains(piaRec.Body.String(), "CA Toronto") {
		t.Fatalf("pia verify failed: code=%d body=%s", piaRec.Code, piaRec.Body.String())
	}
	assertNoSecrets(piaRec.Body.String())

	// Select regions (advances to Step 3).
	selRec := postForm(h, "/setup/pia/select", url.Values{
		"pia_regions": {"us_east", "ca_toronto"},
	}, true)
	if selRec.Code != http.StatusOK || !strings.Contains(selRec.Body.String(), "Step 3: Select VPN Client") {
		t.Fatalf("region select failed: code=%d body=%s", selRec.Code, selRec.Body.String())
	}
	assertNoSecrets(selRec.Body.String())

	// Export redacted snippets.
	expRec := postForm(h, "/setup/complete", url.Values{
		"unifi_vpn_client": {"PIA Home"},
		"notify_url":       {secretNotify},
		"notify_format":    {"ntfy"},
		"action":           {"export"},
	}, true)
	if expRec.Code != http.StatusOK || !strings.Contains(expRec.Body.String(), "Redacted Configuration Export") {
		t.Fatalf("export failed: code=%d body=%s", expRec.Code, expRec.Body.String())
	}
	if !strings.Contains(expRec.Body.String(), "&lt;your-pia-password&gt;") && !strings.Contains(expRec.Body.String(), "<your-pia-password>") {
		t.Fatalf("expected password placeholder in export, got %s", expRec.Body.String())
	}
	assertNoSecrets(expRec.Body.String())

	// Persist & activate (no-JS redirect path tested after htmx check).
	persistRec := postForm(h, "/setup/complete", url.Values{
		"unifi_vpn_client": {"PIA Home"},
		"action":           {"persist"},
	}, true)
	if persistRec.Code != http.StatusOK || persistRec.Header().Get("HX-Redirect") != "/" {
		t.Fatalf("persist failed: code=%d hx-redirect=%q body=%s", persistRec.Code, persistRec.Header().Get("HX-Redirect"), persistRec.Body.String())
	}
	if !configured || saved.UniFiVPNClient != "PIA Home" || saved.PIAPassword != secretPass || saved.NotifyURL != secretNotify {
		t.Fatalf("saved config missing expected fields: configured=%v client=%q", configured, saved.UniFiVPNClient)
	}

	// Lockout: dashboard is served and all /setup/* endpoints return 404.
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(dashRec.Body.String(), "PIA US East") {
		t.Fatalf("expected active dashboard after setup, got %s", dashRec.Body.String())
	}
	for _, path := range []string{"/setup/step", "/setup/unifi/probe", "/setup/unifi/verify", "/setup/pia/verify", "/setup/pia/select", "/setup/complete"} {
		locked := postForm(h, path, url.Values{}, true)
		if locked.Code != http.StatusNotFound {
			t.Fatalf("POST %s after activation status = %d, want 404", path, locked.Code)
		}
	}
}

func TestSetupWizardCSRFAndReadOnlyMode(t *testing.T) {
	backend := &SetupBackend{
		ConfigPath:   "/config/config.json",
		IsConfigured: func() bool { return false },
		CanPersist:   func() bool { return false },
		ProbeCert:    func(ctx context.Context, rawURL string) (*CertSummary, error) { return &CertSummary{SHA256: "AA"}, nil },
		VerifyUniFi: func(ctx context.Context, rawURL, site string, selfHosted bool, certSHA256, apiKey string) (*UniFiVerifyResult, error) {
			return &UniFiVerifyResult{ApplicationVersion: "9.0"}, nil
		},
		VerifyPIA: func(ctx context.Context, username, password string) ([]RegionOption, error) {
			return []RegionOption{{ID: "us_east", Name: "US East"}}, nil
		},
	}
	h := HandlerWithSetup(func() watchdog.Snapshot { return watchdog.Snapshot{TunnelStatus: "UNCONFIGURED"} }, nil, backend)

	for _, path := range []string{"/setup/step", "/setup/unifi/probe", "/setup/unifi/verify", "/setup/pia/verify", "/setup/pia/select", "/setup/complete"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+path, nil)
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cross-origin POST %s status = %d, want 403", path, rec.Code)
		}
	}

	// Complete Steps 1 & 2 with non-htmx POST (should redirect 303).
	r1 := postForm(h, "/setup/unifi/verify", url.Values{"unifi_url": {"https://192.168.1.1"}, "unifi_api_key": {"k"}}, false)
	if r1.Code != http.StatusSeeOther {
		t.Fatalf("no-JS verify status = %d, want 303", r1.Code)
	}
	postForm(h, "/setup/pia/verify", url.Values{"pia_username": {"p1"}, "pia_password": {"pw"}}, false)
	postForm(h, "/setup/pia/select", url.Values{"pia_regions": {"us_east"}}, false)

	// Persist must be refused in read-only mode.
	roRec := postForm(h, "/setup/complete", url.Values{"unifi_vpn_client": {"PIA"}, "action": {"persist"}}, true)
	if !strings.Contains(roRec.Body.String(), "not writable") {
		t.Fatalf("expected read-only message, got %s", roRec.Body.String())
	}
}
