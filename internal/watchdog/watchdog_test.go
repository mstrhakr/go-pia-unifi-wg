package watchdog

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/config"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/pia"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/unifi"
)

type fakePIA struct {
	mu      sync.Mutex
	calls   int
	err     error
	started chan struct{}
	release chan struct{}
}

func (f *fakePIA) Provision(ctx context.Context, user, pass string, regions []string) (*pia.ProvisionResult, error) {
	f.mu.Lock()
	f.calls++
	started := f.started
	release := f.release
	err := f.err
	f.mu.Unlock()

	if started != nil {
		select {
		case <-started:
		default:
			close(started)
		}
	}
	if release != nil {
		<-release
	}
	if err != nil {
		return nil, err
	}
	keys, _ := pia.GenerateKeyPair()
	srvKeys, _ := pia.GenerateKeyPair()
	return &pia.ProvisionResult{
		Region: pia.Region{ID: "us_east", Name: "US East"},
		Server: pia.WireGuardServer{IP: "198.51.100.10", CN: "us-east401.privacy.network"},
		Keys:   keys,
		Peer: pia.AddKeyResult{
			PeerIP:     "10.10.10.2",
			ServerKey:  srvKeys.PublicKey,
			ServerIP:   "198.51.100.10",
			ServerPort: 1337,
		},
	}, nil
}

type fakeUniFi struct {
	mu      sync.Mutex
	row     map[string]any
	conns   []unifi.VPNConnection
	connErr error
	updates int
}

func newFakeUniFi() *fakeUniFi {
	keys, _ := pia.GenerateKeyPair()
	srvKeys, _ := pia.GenerateKeyPair()
	peer := pia.AddKeyResult{PeerIP: "10.0.0.2", ServerKey: srvKeys.PublicKey, ServerIP: "198.51.100.1", ServerPort: 1337}
	return &fakeUniFi{
		row: map[string]any{
			"_id":                                 "wg1",
			"name":                                "PIA",
			"purpose":                             "vpn-client",
			"vpn_type":                            "wireguard-client",
			"wireguard_client_mode":               "file",
			"wireguard_client_configuration_file": pia.BuildConfig(keys, peer, "10.0.0.243", "US East"),
			"ip_subnet":                           "10.0.0.2/32",
			"enabled":                             true,
		},
	}
}

func (f *fakeUniFi) ListNetworks(ctx context.Context) ([]map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return []map[string]any{f.row}, nil
}

func (f *fakeUniFi) UpdateNetwork(ctx context.Context, id string, entry map[string]any) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates++
	f.row = entry
	return entry, nil
}

func (f *fakeUniFi) VPNConnections(ctx context.Context) ([]unifi.VPNConnection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.connErr != nil {
		return nil, f.connErr
	}
	return append([]unifi.VPNConnection(nil), f.conns...), nil
}

func testConfig() config.Config {
	return config.Config{
		PIAUsername:      "p1",
		PIAPassword:      "pw",
		PIARegions:       []string{"us_east"},
		PIADNS:           "10.0.0.243",
		UniFiVPNClient:   "PIA",
		HealthInterval:   time.Minute,
		FailureThreshold: 3,
		RefreshInterval:  18 * time.Hour,
		RotationCooldown: 5 * time.Minute,
	}
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestFailureThresholdAndRecovery(t *testing.T) {
	fp := &fakePIA{}
	fu := newFakeUniFi()
	d := New(testConfig(), fp, fu, quietLogger())

	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTING"}}
	d.CheckHealth(context.Background())
	d.CheckHealth(context.Background())
	if fp.calls != 0 {
		t.Fatalf("rotated too early after 2 failures: calls=%d", fp.calls)
	}

	// Recover before threshold.
	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTED"}}
	d.CheckHealth(context.Background())
	if d.Snapshot().ConsecutiveFailures != 0 {
		t.Fatalf("expected failure counter reset on CONNECTED")
	}

	// Three consecutive failures trigger rotation.
	fu.conns = nil
	d.CheckHealth(context.Background())
	d.CheckHealth(context.Background())
	d.CheckHealth(context.Background())
	if fp.calls != 1 || fu.updates != 1 {
		t.Fatalf("expected 1 rotation after 3 failures, got pia=%d updates=%d", fp.calls, fu.updates)
	}
	if d.Snapshot().ConsecutiveFailures != 0 {
		t.Fatalf("expected failure counter reset after rotation")
	}
}

func TestTransientPollErrorDoesNotRotate(t *testing.T) {
	fp := &fakePIA{}
	fu := newFakeUniFi()
	fu.connErr = errors.New("temporary timeout")
	d := New(testConfig(), fp, fu, quietLogger())

	for i := 0; i < 5; i++ {
		d.CheckHealth(context.Background())
	}
	if fp.calls != 0 || d.Snapshot().ConsecutiveFailures != 0 {
		t.Fatalf("transient API errors must not trigger rotation: calls=%d failures=%d", fp.calls, d.Snapshot().ConsecutiveFailures)
	}
}

func TestStaleRxZombieDetection(t *testing.T) {
	cfg := testConfig()
	cfg.FailureThreshold = 1
	cfg.StaleRxThreshold = 2 * time.Minute

	now := time.Now()
	fp := &fakePIA{}
	fu := newFakeUniFi()
	d := New(cfg, fp, fu, quietLogger())
	d.now = func() time.Time { return now }

	rx := int64(500)
	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTED", RxBytes: &rx}}
	d.CheckHealth(context.Background())
	if fp.calls != 0 {
		t.Fatal("first sample should not trigger rotation")
	}

	// Advancing rx_bytes keeps tunnel healthy.
	now = now.Add(3 * time.Minute)
	rx2 := int64(900)
	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTED", RxBytes: &rx2}}
	d.CheckHealth(context.Background())
	if fp.calls != 0 {
		t.Fatal("advancing rx_bytes should not trigger rotation")
	}

	// Stuck rx_bytes past threshold triggers rotation.
	now = now.Add(3 * time.Minute)
	d.CheckHealth(context.Background())
	if fp.calls != 1 {
		t.Fatalf("expected zombie rotation after stale rx_bytes, calls=%d", fp.calls)
	}
}

func TestCooldownSuppressesRapidRetries(t *testing.T) {
	cfg := testConfig()
	cfg.FailureThreshold = 1
	cfg.RotationCooldown = 10 * time.Minute

	now := time.Now()
	fp := &fakePIA{err: errors.New("PIA unreachable")}
	fu := newFakeUniFi()
	d := New(cfg, fp, fu, quietLogger())
	d.now = func() time.Time { return now }

	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "DISCONNECTED"}}
	d.CheckHealth(context.Background())
	if fp.calls != 1 {
		t.Fatalf("expected first rotation attempt, got %d", fp.calls)
	}

	// Within cooldown: suppressed.
	now = now.Add(2 * time.Minute)
	d.CheckHealth(context.Background())
	if fp.calls != 1 {
		t.Fatalf("expected cooldown to suppress retry, got %d", fp.calls)
	}

	// After cooldown: retried.
	now = now.Add(10 * time.Minute)
	d.CheckHealth(context.Background())
	if fp.calls != 2 {
		t.Fatalf("expected retry after cooldown, got %d", fp.calls)
	}
}

func TestConcurrentRotateRejected(t *testing.T) {
	fp := &fakePIA{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	fu := newFakeUniFi()
	d := New(testConfig(), fp, fu, quietLogger())

	done := make(chan error, 1)
	go func() {
		done <- d.TriggerRotate(context.Background(), "manual")
	}()
	<-fp.started

	if err := d.TriggerRotate(context.Background(), "manual"); !errors.Is(err, ErrRotationInProgress) {
		t.Fatalf("expected ErrRotationInProgress, got %v", err)
	}
	close(fp.release)
	if err := <-done; err != nil {
		t.Fatalf("first rotation failed: %v", err)
	}
}
