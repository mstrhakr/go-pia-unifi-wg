package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/config"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/watchdog"
)

func TestDaemonControllerStandbyToActiveAndLockout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	standby := config.Config{
		FailureThreshold: 3,
		Missing:          []string{"PIA_USERNAME", "UNIFI_URL"},
	}
	ctrl := newDaemonController(ctx, standby, logger, func(cfg config.Config) (watchdog.PIAClient, watchdog.UniFiClient, error) {
		p, u := newDemoBackendsFor(cfg.UniFiVPNClient)
		return p, u, nil
	}, true)

	if ctrl.IsConfigured() {
		t.Fatal("expected controller to start unconfigured")
	}
	if snap := ctrl.Snapshot(); snap.TunnelStatus != "UNCONFIGURED" {
		t.Fatalf("standby status = %q, want UNCONFIGURED", snap.TunnelStatus)
	}
	if err := ctrl.TriggerRotate(ctx, "manual"); err == nil {
		t.Fatal("expected TriggerRotate error while unconfigured")
	}

	activeCfg := config.Config{
		UniFiVPNClient:   "PIA Test Client",
		PIARegions:       []string{"us_east"},
		PIADNS:           config.DefaultPIADNS,
		UniFiSite:        config.DefaultUniFiSite,
		HealthInterval:   30 * time.Second,
		FailureThreshold: 3,
		RefreshInterval:  18 * time.Hour,
		RotationCooldown: 5 * time.Minute,
		HTTPTimeout:      5 * time.Second,
	}
	if err := ctrl.Activate(activeCfg); err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
	if !ctrl.IsConfigured() {
		t.Fatal("expected controller to report configured after Activate")
	}
	if err := ctrl.Activate(activeCfg); !errors.Is(err, errDaemonAlreadyConfigured) {
		t.Fatalf("second Activate err = %v, want errDaemonAlreadyConfigured", err)
	}
	if snap := ctrl.Snapshot(); snap.TargetClient != "PIA Test Client" {
		t.Fatalf("TargetClient = %q, want PIA Test Client", snap.TargetClient)
	}
	if err := ctrl.TriggerRotate(ctx, "manual"); err != nil {
		t.Fatalf("TriggerRotate after Activate failed: %v", err)
	}

	cancel()
	ctrl.Wait()
}
