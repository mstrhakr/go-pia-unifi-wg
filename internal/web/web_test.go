package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/watchdog"
)

func sampleSnapshot() watchdog.Snapshot {
	rx := int64(2048)
	tx := int64(1024)
	return watchdog.Snapshot{
		TargetClient:     "PIA US East",
		TargetMode:       "file",
		Regions:          []string{"us_east"},
		TunnelStatus:     "CONNECTED",
		RxBytes:          &rx,
		TxBytes:          &tx,
		FailureThreshold: 3,
		LastPollAt:       time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC),
		CurrentServerCN:  "us-east401.privacy.network",
		CurrentEndpoint:  "198.51.100.1:1337",
		CurrentPeerIP:    "10.1.2.3",
		Events:           []watchdog.Event{{At: time.Now().UTC(), Level: "info", Message: "watchdog started"}},
	}
}

func TestDashboardAndHealthz(t *testing.T) {
	h := Handler(sampleSnapshot, nil)

	// Dashboard HTML + CSP headers.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "PIA US East") || !strings.Contains(rec.Body.String(), "CONNECTED") {
		t.Fatalf("dashboard missing tunnel details")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP header")
	}

	// Partial endpoint.
	pReq := httptest.NewRequest(http.MethodGet, "/partials/status", nil)
	pRec := httptest.NewRecorder()
	h.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusOK || !strings.Contains(pRec.Body.String(), "2.0 KiB / 1.0 KiB") {
		t.Fatalf("GET /partials/status unexpected: code=%d body=%s", pRec.Code, pRec.Body.String())
	}

	// Healthz JSON.
	hReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hRec := httptest.NewRecorder()
	h.ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d", hRec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(hRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid healthz JSON: %v", err)
	}
	if payload["status"] != "ok" || payload["tunnel_status"] != "CONNECTED" {
		t.Fatalf("unexpected healthz payload: %#v", payload)
	}

	// Region fallback when server CN is absent.
	regionHandler := Handler(func() watchdog.Snapshot {
		s := sampleSnapshot()
		s.CurrentServerCN = ""
		s.CurrentRegion = "CA Toronto"
		return s
	}, nil)
	rReq := httptest.NewRequest(http.MethodGet, "/partials/status", nil)
	rRec := httptest.NewRecorder()
	regionHandler.ServeHTTP(rRec, rReq)
	if rRec.Code != http.StatusOK || !strings.Contains(rRec.Body.String(), `<dd id="current-server">CA Toronto</dd>`) {
		t.Fatalf("expected region fallback in #current-server: %s", rRec.Body.String())
	}
}

func TestRotateActionCSRFProtection(t *testing.T) {
	triggered := make(chan string, 1)
	h := Handler(sampleSnapshot, func(ctx context.Context, reason string) error {
		triggered <- reason
		return nil
	})

	// Cross-origin request must be rejected.
	badReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/actions/rotate", nil)
	badReq.Host = "127.0.0.1:8080"
	badReq.Header.Set("Origin", "https://evil.example")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST status = %d, want 403", badRec.Code)
	}

	// Cross-site Sec-Fetch-Site must be rejected even without Origin.
	sfsBad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/actions/rotate", nil)
	sfsBad.Host = "127.0.0.1:8080"
	sfsBad.Header.Set("Sec-Fetch-Site", "cross-site")
	sfsBadRec := httptest.NewRecorder()
	h.ServeHTTP(sfsBadRec, sfsBad)
	if sfsBadRec.Code != http.StatusForbidden {
		t.Fatalf("cross-site Sec-Fetch-Site POST status = %d, want 403", sfsBadRec.Code)
	}

	// Same-origin htmx request (and Origin: null from Referrer-Policy: no-referrer) allowed.
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/actions/rotate", nil)
	okReq.Host = "127.0.0.1:8080"
	okReq.Header.Set("Origin", "null")
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	okReq.Header.Set("HX-Request", "true")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("same-origin POST status = %d, want 200", okRec.Code)
	}
	select {
	case reason := <-triggered:
		if reason != "manual" {
			t.Fatalf("reason = %q, want manual", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("rotate callback was not invoked")
	}
}
