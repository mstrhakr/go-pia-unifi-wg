package watchdog

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/config"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/notify"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/pia"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/unifi"
)

type fakePIA struct {
	mu          sync.Mutex
	calls       int
	regionsSeen [][]string
	err         error
	started     chan struct{}
	release     chan struct{}
}

func (f *fakePIA) Provision(ctx context.Context, user, pass string, regions []string) (*pia.ProvisionResult, error) {
	f.mu.Lock()
	f.calls++
	f.regionsSeen = append(f.regionsSeen, append([]string(nil), regions...))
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
	mu        sync.Mutex
	row       map[string]any
	extraRows []map[string]any
	conns     []unifi.VPNConnection
	connFn    func(updates int, pollCall int) []unifi.VPNConnection
	connErr   error
	updates   int
	creates   int
	pollCalls int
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
	var out []map[string]any
	if f.row != nil {
		out = append(out, f.row)
	}
	out = append(out, f.extraRows...)
	return out, nil
}

func (f *fakeUniFi) UpdateNetwork(ctx context.Context, id string, entry map[string]any) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates++
	f.row = entry
	return entry, nil
}

func (f *fakeUniFi) CreateNetwork(ctx context.Context, entry map[string]any) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	created := make(map[string]any, len(entry)+1)
	for k, v := range entry {
		created[k] = v
	}
	created["_id"] = "wg-created-1"
	f.row = created
	return created, nil
}

func (f *fakeUniFi) VPNConnections(ctx context.Context) ([]unifi.VPNConnection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pollCalls++
	if f.connErr != nil {
		return nil, f.connErr
	}
	if f.connFn != nil {
		return f.connFn(f.updates, f.pollCalls), nil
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

func TestStartupHydratesSnapshotWithoutRotation(t *testing.T) {
	// File-mode hydration with # Server: comment.
	keys, _ := pia.GenerateKeyPair()
	srvKeys, _ := pia.GenerateKeyPair()
	initialPeer := pia.AddKeyResult{PeerIP: "10.0.0.9", ServerKey: srvKeys.PublicKey, ServerIP: "198.51.100.7", ServerPort: 1337}
	fp := &fakePIA{}
	fu := &fakeUniFi{
		row: map[string]any{
			"_id":                                 "wg-file",
			"name":                                "PIA",
			"purpose":                             "vpn-client",
			"vpn_type":                            "wireguard-client",
			"wireguard_client_mode":               "file",
			"wireguard_client_configuration_file": pia.BuildConfigWithServer(keys, initialPeer, "10.0.0.243", "CA Toronto", "ca-toronto402.privacy.network"),
			"ip_subnet":                           "10.0.0.9/32",
			"enabled":                             true,
		},
		conns: []unifi.VPNConnection{{NetworkID: "wg-file", Status: "CONNECTED"}},
	}
	d := New(testConfig(), fp, fu, quietLogger())
	d.CheckHealth(context.Background())

	if fp.calls != 0 {
		t.Fatalf("expected no rotation during startup hydration, got %d", fp.calls)
	}
	snap := d.Snapshot()
	if snap.CurrentServerCN != "ca-toronto402.privacy.network" || snap.CurrentEndpoint != "198.51.100.7:1337" || snap.CurrentPeerIP != "10.0.0.9" || snap.CurrentRegion != "CA Toronto" {
		t.Fatalf("unexpected hydrated file snapshot: %+v", snap)
	}

	// Subsequent rotation replaces hydrated values with newly provisioned server info.
	if err := d.TriggerRotate(context.Background(), "manual"); err != nil {
		t.Fatalf("TriggerRotate() error = %v", err)
	}
	after := d.Snapshot()
	if after.CurrentServerCN != "us-east401.privacy.network" || after.CurrentEndpoint != "198.51.100.10:1337" || after.CurrentPeerIP != "10.10.10.2" {
		t.Fatalf("expected rotation to overwrite hydrated values: %+v", after)
	}

	// Manual-mode hydration.
	fpManual := &fakePIA{}
	fuManual := &fakeUniFi{
		row: map[string]any{
			"_id":                              "wg-manual",
			"name":                             "PIA",
			"purpose":                          "vpn-client",
			"vpn_type":                         "wireguard-client",
			"wireguard_client_mode":            "manual",
			"x_wireguard_private_key":          keys.PrivateKey,
			"wireguard_client_peer_public_key": srvKeys.PublicKey,
			"wireguard_client_peer_ip":         "203.0.113.12",
			"wireguard_client_peer_port":       1337,
			"ip_subnet":                        "10.12.34.56/32",
			"enabled":                          true,
		},
		conns: []unifi.VPNConnection{{NetworkID: "wg-manual", Status: "CONNECTED"}},
	}
	dm := New(testConfig(), fpManual, fuManual, quietLogger())
	dm.CheckHealth(context.Background())

	if fpManual.calls != 0 {
		t.Fatalf("expected no rotation during manual hydration, got %d", fpManual.calls)
	}
	mSnap := dm.Snapshot()
	if mSnap.CurrentEndpoint != "203.0.113.12:1337" || mSnap.CurrentPeerIP != "10.12.34.56" {
		t.Fatalf("unexpected hydrated manual snapshot: %+v", mSnap)
	}
}

func TestRotateVerifySucceedsOnRetryPoll(t *testing.T) {
	cfg := testConfig()
	cfg.RotateVerifyTimeout = 40 * time.Millisecond
	fp := &fakePIA{}
	fu := newFakeUniFi()
	fu.connFn = func(updates, pollCall int) []unifi.VPNConnection {
		if pollCall == 1 {
			return []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTING"}}
		}
		return []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTED"}}
	}
	d := New(cfg, fp, fu, quietLogger())
	d.verifyPollInterval = 5 * time.Millisecond

	if err := d.TriggerRotate(context.Background(), "manual"); err != nil {
		t.Fatalf("TriggerRotate() error = %v", err)
	}
	if fp.calls != 1 || fu.updates != 1 {
		t.Fatalf("expected 1 attempt, got pia=%d updates=%d", fp.calls, fu.updates)
	}
	if d.Snapshot().TunnelStatus != "CONNECTED" {
		t.Fatalf("expected CONNECTED status, got %q", d.Snapshot().TunnelStatus)
	}
}

func TestRotateVerifyFailsOverToNextRegion(t *testing.T) {
	cfg := testConfig()
	cfg.PIARegions = []string{"ca_toronto", "ca_ontario"}
	cfg.RotateVerifyTimeout = 25 * time.Millisecond
	fp := &fakePIA{}
	fu := newFakeUniFi()
	fu.connFn = func(updates, pollCall int) []unifi.VPNConnection {
		if updates == 1 {
			return []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTING"}}
		}
		return []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTED"}}
	}
	d := New(cfg, fp, fu, quietLogger())
	d.verifyPollInterval = 5 * time.Millisecond

	if err := d.TriggerRotate(context.Background(), "health_failure"); err != nil {
		t.Fatalf("TriggerRotate() failover error = %v", err)
	}
	if fp.calls != 2 || fu.updates != 2 {
		t.Fatalf("expected 2 attempts, got pia=%d updates=%d", fp.calls, fu.updates)
	}
	if len(fp.regionsSeen) != 2 || fp.regionsSeen[0][0] != "ca_toronto" || fp.regionsSeen[1][0] != "ca_ontario" {
		t.Fatalf("expected rotated regions on failover, got %#v", fp.regionsSeen)
	}
	if d.Snapshot().TunnelStatus != "CONNECTED" {
		t.Fatalf("expected CONNECTED after failover, got %q", d.Snapshot().TunnelStatus)
	}
}

func TestRotateVerifyExhaustsAttempts(t *testing.T) {
	cfg := testConfig()
	cfg.RotateVerifyTimeout = 15 * time.Millisecond
	fp := &fakePIA{}
	fu := newFakeUniFi()
	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTING"}}
	d := New(cfg, fp, fu, quietLogger())
	d.verifyPollInterval = 5 * time.Millisecond

	err := d.TriggerRotate(context.Background(), "manual")
	if err == nil || !strings.Contains(err.Error(), "3 attempt(s)") || !strings.Contains(err.Error(), "CONNECTING") {
		t.Fatalf("expected exhaustion error, got %v", err)
	}
	if fp.calls != 3 || fu.updates != 3 {
		t.Fatalf("expected 3 attempts, got pia=%d updates=%d", fp.calls, fu.updates)
	}
	if d.Snapshot().LastRotationError == "" {
		t.Fatal("expected LastRotationError populated")
	}
}

func TestRotateVerifyRespectsCancellation(t *testing.T) {
	cfg := testConfig()
	cfg.RotateVerifyTimeout = 5 * time.Second
	fp := &fakePIA{}
	fu := newFakeUniFi()
	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTING"}}
	d := New(cfg, fp, fu, quietLogger())
	d.verifyPollInterval = 50 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := d.TriggerRotate(ctx, "manual")
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation error, got %v", err)
	}
	if fp.calls != 1 {
		t.Fatalf("expected no retry after cancellation, got pia=%d", fp.calls)
	}
}

type fakeNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (n *fakeNotifier) Send(ctx context.Context, evt notify.Event) error {
	n.mu.Lock()
	n.events = append(n.events, evt)
	n.mu.Unlock()
	return nil
}

func (n *fakeNotifier) list() []notify.Event {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]notify.Event(nil), n.events...)
}

func TestWatchdogNotificationsFailureAndSelfHeal(t *testing.T) {
	fp := &fakePIA{err: errors.New("PIA unreachable")}
	fu := newFakeUniFi()
	fn := &fakeNotifier{}
	d := New(testConfig(), fp, fu, quietLogger())
	d.SetNotifier(fn)

	if err := d.TriggerRotate(context.Background(), "health_failure"); err == nil {
		t.Fatal("expected rotation failure")
	}
	evts := fn.list()
	if len(evts) != 1 || evts[0].Kind != notify.EventRotationFailed {
		t.Fatalf("expected rotation_failed event, got %+v", evts)
	}

	fp.mu.Lock()
	fp.err = nil
	fp.mu.Unlock()
	if err := d.TriggerRotate(context.Background(), "health_failure"); err != nil {
		t.Fatalf("expected recovery rotation to succeed: %v", err)
	}
	evts = fn.list()
	if len(evts) != 2 || evts[1].Kind != notify.EventSelfHealed {
		t.Fatalf("expected self_healed event, got %+v", evts)
	}
}

func TestWatchdogNotificationsCertMismatchAndRecovery(t *testing.T) {
	fp := &fakePIA{}
	fu := newFakeUniFi()
	fu.connErr = errors.New("UniFi certificate SHA-256 mismatch")
	fn := &fakeNotifier{}
	d := New(testConfig(), fp, fu, quietLogger())
	d.SetNotifier(fn)

	d.CheckHealth(context.Background())
	evts := fn.list()
	if len(evts) != 1 || evts[0].Kind != notify.EventCertMismatch {
		t.Fatalf("expected cert_mismatch event, got %+v", evts)
	}

	fu.mu.Lock()
	fu.connErr = nil
	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTED"}}
	fu.mu.Unlock()
	d.CheckHealth(context.Background())
	evts = fn.list()
	if len(evts) != 2 || evts[1].Kind != notify.EventRecovered {
		t.Fatalf("expected recovered event, got %+v", evts)
	}
}

func TestWatchdogSingleBlipDoesNotNotifyRecovery(t *testing.T) {
	fp := &fakePIA{}
	fu := newFakeUniFi()
	fn := &fakeNotifier{}
	d := New(testConfig(), fp, fu, quietLogger())
	d.SetNotifier(fn)

	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTING"}}
	d.CheckHealth(context.Background())
	fu.conns = []unifi.VPNConnection{{NetworkID: "wg1", Status: "CONNECTED"}}
	d.CheckHealth(context.Background())

	if evts := fn.list(); len(evts) != 0 {
		t.Fatalf("expected zero notifications for single transient blip, got %+v", evts)
	}
}

func TestWatchdogMissingClientAutoCreateDefaultFalseAndOptIn(t *testing.T) {
	// Default UniFiAutoCreateClient=false must NOT create a client.
	fp := &fakePIA{}
	fu := &fakeUniFi{}
	cfg := testConfig()
	cfg.UniFiVPNClient = "PIA New"
	d := New(cfg, fp, fu, quietLogger())
	d.CheckHealth(context.Background())

	if fu.creates != 0 {
		t.Fatalf("expected 0 CreateNetwork calls when auto-create is false, got %d", fu.creates)
	}
	if snap := d.Snapshot(); !snap.TargetMissing {
		t.Fatalf("expected TargetMissing=true when client is absent, got %+v", snap)
	}

	// Explicit CreateClient creates once, clears TargetMissing, and records Policy-Based Routes reminder.
	assessment, err := d.CreateClient(context.Background(), "manual_create", false)
	if err != nil {
		t.Fatalf("CreateClient failed: %v", err)
	}
	if assessment.ID != "wg-created-1" || assessment.Mode != "file" || fu.creates != 1 {
		t.Fatalf("unexpected CreateClient result: %+v creates=%d", assessment, fu.creates)
	}
	snap := d.Snapshot()
	if snap.TargetMissing || snap.TargetID != "wg-created-1" {
		t.Fatalf("expected TargetMissing cleared and TargetID set, got %+v", snap)
	}
	foundReminder := false
	for _, e := range snap.Events {
		if strings.Contains(e.Message, "Policy-Based Routes") {
			foundReminder = true
		}
		if strings.Contains(e.Message, "PrivateKey") {
			t.Fatalf("event leaked private key: %q", e.Message)
		}
	}
	if !foundReminder {
		t.Fatalf("expected Policy-Based Routes reminder event, got %+v", snap.Events)
	}

	// Opt-in auto-create via CheckHealth creates on missing client.
	fu2 := &fakeUniFi{conns: []unifi.VPNConnection{{NetworkID: "wg-created-1", Status: "CONNECTED"}}}
	cfg2 := testConfig()
	cfg2.UniFiVPNClient = "PIA Auto"
	cfg2.UniFiAutoCreateClient = true
	d2 := New(cfg2, &fakePIA{}, fu2, quietLogger())
	d2.CheckHealth(context.Background())
	if fu2.creates != 1 || d2.Snapshot().TargetMissing || d2.Snapshot().TunnelStatus != "CONNECTED" {
		t.Fatalf("auto-create failed: creates=%d snap=%+v", fu2.creates, d2.Snapshot())
	}

	// Calling CheckHealth again must NOT create duplicates.
	d2.CheckHealth(context.Background())
	if fu2.creates != 1 {
		t.Fatalf("expected no duplicate CreateNetwork calls, got %d", fu2.creates)
	}
}

func TestWatchdogCreateClientRefusesDuplicateAndNonWGCollision(t *testing.T) {
	fu := newFakeUniFi()
	cfg := testConfig()
	d := New(cfg, &fakePIA{}, fu, quietLogger())
	if _, err := d.CreateClient(context.Background(), "init-client", false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate client error, got %v", err)
	}
	if fu.creates != 0 {
		t.Fatalf("expected 0 creates on duplicate, got %d", fu.creates)
	}

	fu2 := &fakeUniFi{
		extraRows: []map[string]any{{"_id": "lan1", "name": "Default LAN", "purpose": "corporate"}},
	}
	cfg2 := testConfig()
	cfg2.UniFiVPNClient = "Default LAN"
	cfg2.UniFiAutoCreateClient = true
	d2 := New(cfg2, &fakePIA{}, fu2, quietLogger())
	if _, err := d2.CreateClient(context.Background(), "init-client", false); err == nil || !strings.Contains(err.Error(), "not a WireGuard VPN client") {
		t.Fatalf("expected non-WG collision error, got %v", err)
	}
	if fu2.creates != 0 {
		t.Fatalf("expected 0 creates on non-WG collision, got %d", fu2.creates)
	}
}
