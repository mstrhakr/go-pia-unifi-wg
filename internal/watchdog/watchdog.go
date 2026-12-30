package watchdog

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/config"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/notify"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/pia"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/unifi"
)

const (
	maxEvents                 = 25
	defaultVerifyPollInterval = 3 * time.Second
	maxVerifyFailoverAttempts = 3
)

// ErrRotationInProgress is returned when a rotation is requested while one is already running.
var ErrRotationInProgress = errors.New("rotation already in progress")

// PIAClient is the subset of pia.Client required by the watchdog.
type PIAClient interface {
	Provision(ctx context.Context, username, password string, regionIDs []string) (*pia.ProvisionResult, error)
}

// UniFiClient is the subset of unifi.Client required by the watchdog.
type UniFiClient interface {
	ListNetworks(ctx context.Context) ([]map[string]any, error)
	UpdateNetwork(ctx context.Context, id string, entry map[string]any) (map[string]any, error)
	CreateNetwork(ctx context.Context, entry map[string]any) (map[string]any, error)
	VPNConnections(ctx context.Context) ([]unifi.VPNConnection, error)
}

// Notifier dispatches optional outbound alerts.
type Notifier interface {
	Send(ctx context.Context, evt notify.Event) error
}

// Event is a timestamped, secret-free audit record shown in the status UI.
type Event struct {
	At      time.Time
	Level   string
	Message string
}

// Snapshot is a thread-safe copy of the daemon's current state.
type Snapshot struct {
	TargetClient        string
	TargetID            string
	TargetMode          string
	TargetMissing       bool
	Regions             []string
	TunnelStatus        string
	TunnelNotes         []string
	RxBytes             *int64
	TxBytes             *int64
	ConsecutiveFailures int
	FailureThreshold    int
	LastPollAt          time.Time
	LastPollError       string
	LastRotationAt      time.Time
	LastRotationReason  string
	LastRotationError   string
	Rotating            bool
	CurrentServerCN     string
	CurrentEndpoint     string
	CurrentPeerIP       string
	CurrentRegion       string
	NextRefreshAt       time.Time
	Events              []Event
}

// Daemon coordinates health polling, zombie detection, proactive rotation, and on-demand sync.
type Daemon struct {
	cfg                config.Config
	pia                PIAClient
	unifi              UniFiClient
	notifier           Notifier
	logger             *slog.Logger
	now                func() time.Time
	verifyPollInterval time.Duration

	mu                  sync.RWMutex
	snap                Snapshot
	lastRotationAttempt time.Time
	lastRxBytes         *int64
	lastRxChangeAt      time.Time
	alertedOutage       bool
	refreshResetCh      chan struct{}
	rotateMu            sync.Mutex
}

// New constructs a watchdog Daemon.
func New(cfg config.Config, piaClient PIAClient, unifiClient UniFiClient, logger *slog.Logger) *Daemon {
	if logger == nil {
		logger = slog.Default()
	}
	return &Daemon{
		cfg:                cfg,
		pia:                piaClient,
		unifi:              unifiClient,
		logger:             logger,
		now:                time.Now,
		verifyPollInterval: defaultVerifyPollInterval,
		snap: Snapshot{
			TargetClient:     cfg.UniFiVPNClient,
			Regions:          append([]string(nil), cfg.PIARegions...),
			TunnelStatus:     "UNKNOWN",
			FailureThreshold: cfg.FailureThreshold,
		},
		refreshResetCh: make(chan struct{}, 1),
	}
}

// SetNotifier attaches an optional outbound notification sender.
func (d *Daemon) SetNotifier(n Notifier) {
	d.mu.Lock()
	d.notifier = n
	d.mu.Unlock()
}

// Snapshot returns a copy of the daemon's current status.
func (d *Daemon) Snapshot() Snapshot {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := d.snap
	out.Regions = append([]string(nil), d.snap.Regions...)
	out.TunnelNotes = append([]string(nil), d.snap.TunnelNotes...)
	if d.snap.RxBytes != nil {
		v := *d.snap.RxBytes
		out.RxBytes = &v
	}
	if d.snap.TxBytes != nil {
		v := *d.snap.TxBytes
		out.TxBytes = &v
	}
	out.Events = append([]Event(nil), d.snap.Events...)
	return out
}

// Run executes the health and proactive refresh loops until ctx is canceled.
func (d *Daemon) Run(ctx context.Context) {
	now := d.now()
	d.mu.Lock()
	d.snap.NextRefreshAt = now.Add(d.cfg.RefreshInterval)
	d.mu.Unlock()

	d.recordEvent("info", fmt.Sprintf("watchdog started for %q (health=%s, refresh=%s, threshold=%d)",
		d.cfg.UniFiVPNClient, d.cfg.HealthInterval, d.cfg.RefreshInterval, d.cfg.FailureThreshold))

	if d.cfg.SyncOnStartup {
		if err := d.TriggerRotate(ctx, "startup"); err != nil && !errors.Is(err, context.Canceled) {
			d.logger.Error("startup rotation failed", "error", err)
		}
	} else {
		d.CheckHealth(ctx)
	}

	healthTicker := time.NewTicker(d.cfg.HealthInterval)
	defer healthTicker.Stop()
	refreshTimer := time.NewTimer(d.cfg.RefreshInterval)
	defer refreshTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			d.recordEvent("info", "watchdog stopping")
			return
		case <-d.refreshResetCh:
			resetTimer(refreshTimer, d.cfg.RefreshInterval)
			d.mu.Lock()
			d.snap.NextRefreshAt = d.now().Add(d.cfg.RefreshInterval)
			d.mu.Unlock()
		case <-healthTicker.C:
			d.CheckHealth(ctx)
		case <-refreshTimer.C:
			if err := d.TriggerRotate(ctx, "scheduled_refresh"); err != nil && !errors.Is(err, ErrRotationInProgress) {
				d.logger.Error("scheduled refresh failed", "error", err)
			}
			// Always re-arm the timer (a successful TriggerRotate will also signal refreshResetCh).
			resetTimer(refreshTimer, d.cfg.RefreshInterval)
			d.mu.Lock()
			d.snap.NextRefreshAt = d.now().Add(d.cfg.RefreshInterval)
			d.mu.Unlock()
		}
	}
}

// CheckHealth polls UniFi VPN client status and triggers rotation after FailureThreshold consecutive failures.
func (d *Daemon) CheckHealth(ctx context.Context) {
	if err := d.ensureTargetResolved(ctx); err != nil {
		if errors.Is(err, unifi.ErrClientNotFound) && d.cfg.UniFiAutoCreateClient {
			if _, cErr := d.CreateClient(ctx, "auto_create", false); cErr != nil {
				d.logger.Warn("auto-create of UniFi VPN client failed", "error", cErr)
				d.mu.Lock()
				d.snap.LastPollAt = d.now()
				d.snap.LastPollError = cErr.Error()
				d.snap.TargetMissing = true
				d.mu.Unlock()
				return
			}
		} else {
			d.logger.Warn("failed to resolve UniFi VPN client", "error", err)
			d.mu.Lock()
			d.snap.LastPollAt = d.now()
			d.snap.LastPollError = err.Error()
			d.snap.TargetMissing = errors.Is(err, unifi.ErrClientNotFound)
			clientName := d.snap.TargetClient
			if isCertError(err) {
				d.alertedOutage = true
			}
			d.mu.Unlock()
			if isCertError(err) {
				d.sendNotification(ctx, notify.Event{
					Kind:     notify.EventCertMismatch,
					Severity: "error",
					Title:    "UniFi TLS certificate verification failed",
					Message:  fmt.Sprintf("Client %q: %s. Re-run -diagnose and update UNIFI_CERT_SHA256 or UNIFI_CA_CERT_PATH.", clientName, err.Error()),
					Client:   clientName,
				})
			}
			return
		}
	}

	conns, err := d.unifi.VPNConnections(ctx)
	if err != nil {
		// Transient UniFi API errors must NOT count as VPN failures.
		d.logger.Warn("failed to poll UniFi VPN status", "error", err)
		d.mu.Lock()
		d.snap.LastPollAt = d.now()
		d.snap.LastPollError = err.Error()
		clientName := d.snap.TargetClient
		if isCertError(err) {
			d.alertedOutage = true
		}
		d.mu.Unlock()
		if isCertError(err) {
			d.sendNotification(ctx, notify.Event{
				Kind:     notify.EventCertMismatch,
				Severity: "error",
				Title:    "UniFi TLS certificate verification failed",
				Message:  fmt.Sprintf("Client %q: %s. Re-run -diagnose and update UNIFI_CERT_SHA256 or UNIFI_CA_CERT_PATH.", clientName, err.Error()),
				Client:   clientName,
			})
		}
		return
	}

	targetID := d.Snapshot().TargetID
	var matched *unifi.VPNConnection
	for i := range conns {
		if conns[i].NetworkID == targetID {
			matched = &conns[i]
			break
		}
	}

	now := d.now()
	var (
		status        string
		notes         []string
		rxBytes       *int64
		txBytes       *int64
		unhealthyDesc string
	)
	if matched == nil {
		status = "MISSING"
		unhealthyDesc = "tunnel absent from vpn/connections (Not Established)"
	} else {
		status = strings.ToUpper(strings.TrimSpace(matched.Status))
		if status == "" {
			status = "UNKNOWN"
		}
		notes = append([]string(nil), matched.Notes...)
		rxBytes = matched.RxBytes
		txBytes = matched.TxBytes
		if status != "CONNECTED" {
			unhealthyDesc = fmt.Sprintf("tunnel status is %s", status)
			if len(notes) > 0 {
				unhealthyDesc += " (" + strings.Join(notes, ", ") + ")"
			}
		} else if d.cfg.StaleRxThreshold > 0 && rxBytes != nil {
			if d.isRxStale(*rxBytes, now) {
				unhealthyDesc = fmt.Sprintf("rx_bytes unchanged at %d for >= %s", *rxBytes, d.cfg.StaleRxThreshold)
			}
		}
	}

	var shouldRotate bool
	var notifyRecovered bool
	var clientName string
	var failures int
	d.mu.Lock()
	clientName = d.snap.TargetClient
	d.snap.LastPollAt = now
	d.snap.LastPollError = ""
	d.snap.TunnelStatus = status
	d.snap.TunnelNotes = notes
	if rxBytes != nil {
		v := *rxBytes
		d.snap.RxBytes = &v
	} else {
		d.snap.RxBytes = nil
	}
	if txBytes != nil {
		v := *txBytes
		d.snap.TxBytes = &v
	} else {
		d.snap.TxBytes = nil
	}

	if unhealthyDesc == "" {
		prevFailures := d.snap.ConsecutiveFailures
		if prevFailures > 0 {
			d.logger.Info("VPN tunnel recovered", "client", d.snap.TargetClient, "status", status)
			d.appendEventLocked("info", fmt.Sprintf("tunnel recovered (%s)", status))
		}
		if prevFailures >= d.cfg.FailureThreshold || d.alertedOutage {
			notifyRecovered = true
			d.alertedOutage = false
		}
		d.snap.ConsecutiveFailures = 0
	} else {
		d.snap.ConsecutiveFailures++
		failures = d.snap.ConsecutiveFailures
		d.logger.Warn("VPN tunnel health check failed",
			"client", d.snap.TargetClient,
			"reason", unhealthyDesc,
			"failures", failures,
			"threshold", d.cfg.FailureThreshold)
		d.appendEventLocked("warn", fmt.Sprintf("health check %d/%d: %s", failures, d.cfg.FailureThreshold, unhealthyDesc))
		if failures >= d.cfg.FailureThreshold {
			if d.lastRotationAttempt.IsZero() || now.Sub(d.lastRotationAttempt) >= d.cfg.RotationCooldown {
				shouldRotate = true
			} else {
				remaining := d.cfg.RotationCooldown - now.Sub(d.lastRotationAttempt)
				d.logger.Info("rotation suppressed by cooldown", "remaining", remaining.Round(time.Second))
			}
		}
	}
	d.mu.Unlock()

	if notifyRecovered {
		d.sendNotification(ctx, notify.Event{
			Kind:     notify.EventRecovered,
			Severity: "info",
			Title:    "WireGuard tunnel recovered",
			Message:  fmt.Sprintf("Client %q is %s again.", clientName, status),
			Client:   clientName,
		})
	}

	if shouldRotate {
		if err := d.TriggerRotate(ctx, "health_failure"); err != nil && !errors.Is(err, ErrRotationInProgress) {
			d.logger.Error("self-heal rotation failed", "error", err)
		}
	}
}

func (d *Daemon) isRxStale(current int64, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lastRxBytes == nil || *d.lastRxBytes != current {
		v := current
		d.lastRxBytes = &v
		d.lastRxChangeAt = now
		return false
	}
	return now.Sub(d.lastRxChangeAt) >= d.cfg.StaleRxThreshold
}

func (d *Daemon) ensureTargetResolved(ctx context.Context) error {
	d.mu.RLock()
	hasID := d.snap.TargetID != ""
	d.mu.RUnlock()
	if hasID {
		return nil
	}
	networks, err := d.unifi.ListNetworks(ctx)
	if err != nil {
		return err
	}
	row, err := unifi.FindWireGuardClient(networks, d.cfg.UniFiVPNClient)
	if err != nil {
		return err
	}
	assessment, err := unifi.AssessRow(row)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.snap.TargetID = assessment.ID
	d.snap.TargetClient = assessment.Name
	d.snap.TargetMode = assessment.Mode
	d.snap.TargetMissing = false
	if d.snap.CurrentServerCN == "" && assessment.CurrentServerCN != "" {
		d.snap.CurrentServerCN = assessment.CurrentServerCN
	}
	if d.snap.CurrentEndpoint == "" && assessment.CurrentEndpoint != "" {
		d.snap.CurrentEndpoint = assessment.CurrentEndpoint
	}
	if d.snap.CurrentPeerIP == "" && assessment.CurrentPeerIP != "" {
		d.snap.CurrentPeerIP = assessment.CurrentPeerIP
	}
	if d.snap.CurrentRegion == "" && assessment.CurrentRegion != "" {
		d.snap.CurrentRegion = assessment.CurrentRegion
	}
	d.mu.Unlock()
	return nil
}

// CreateClient provisions live PIA credentials and creates a new file-mode WireGuard
// VPN client on UniFi when none matching cfg.UniFiVPNClient exists yet.
func (d *Daemon) CreateClient(ctx context.Context, reason string, dryRun bool) (unifi.RowAssessment, error) {
	if !d.rotateMu.TryLock() {
		return unifi.RowAssessment{}, ErrRotationInProgress
	}
	defer d.rotateMu.Unlock()

	now := d.now()
	d.mu.Lock()
	d.snap.Rotating = true
	d.lastRotationAttempt = now
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.snap.Rotating = false
		d.mu.Unlock()
	}()

	assessment, err := d.createClientUnlocked(ctx, reason, dryRun)
	if err != nil {
		d.mu.Lock()
		d.snap.LastRotationError = err.Error()
		d.snap.LastRotationReason = reason
		d.appendEventLocked("error", fmt.Sprintf("client creation failed (%s): %s", reason, err.Error()))
		d.mu.Unlock()
		return unifi.RowAssessment{}, err
	}
	return assessment, nil
}

func (d *Daemon) createClientUnlocked(ctx context.Context, reason string, dryRun bool) (unifi.RowAssessment, error) {
	networks, err := d.unifi.ListNetworks(ctx)
	if err != nil {
		return unifi.RowAssessment{}, fmt.Errorf("list UniFi networks: %w", err)
	}
	if existing, err := unifi.FindWireGuardClient(networks, d.cfg.UniFiVPNClient); err == nil {
		a, aErr := unifi.AssessRow(existing)
		if aErr != nil {
			return unifi.RowAssessment{}, fmt.Errorf("WireGuard VPN client %q already exists (%v)", d.cfg.UniFiVPNClient, aErr)
		}
		return a, fmt.Errorf("WireGuard VPN client %q already exists (id=%s)", a.Name, a.ID)
	} else if !errors.Is(err, unifi.ErrClientNotFound) {
		return unifi.RowAssessment{}, err
	}

	name, err := unifi.ValidateClientName(d.cfg.UniFiVPNClient)
	if err != nil {
		return unifi.RowAssessment{}, err
	}

	dns := d.cfg.PIADNS
	if dns == "" {
		dns = config.DefaultPIADNS
	}
	prov, err := d.pia.Provision(ctx, d.cfg.PIAUsername, d.cfg.PIAPassword, d.cfg.PIARegions)
	if err != nil {
		return unifi.RowAssessment{}, fmt.Errorf("provision PIA WireGuard: %w", err)
	}
	conf := pia.BuildConfigWithServer(prov.Keys, prov.Peer, dns, prov.Region.Name, prov.Server.CN)
	fileName := pia.ConfigFileName(prov.Region.ID)
	payload, err := unifi.NewFileModeWireGuardClient(name, conf, fileName, prov.Peer.PeerIP)
	if err != nil {
		return unifi.RowAssessment{}, err
	}
	endpoint := fmt.Sprintf("%s:%d", prov.Peer.ServerIP, prov.Peer.ServerPort)

	if dryRun {
		d.logger.Info("dry run complete; UniFi client not created",
			"client", name,
			"mode", "file",
			"region", prov.Region.ID,
			"server", prov.Server.CN,
			"endpoint", endpoint)
		d.recordEvent("info", fmt.Sprintf("dry run would create WireGuard client %q (%s, %s)", name, prov.Server.CN, endpoint))
		return unifi.RowAssessment{
			Name:            name,
			Mode:            "file",
			Enabled:         true,
			ExistingDNS:     dns,
			CurrentServerCN: prov.Server.CN,
			CurrentEndpoint: endpoint,
			CurrentPeerIP:   prov.Peer.PeerIP,
			CurrentRegion:   prov.Region.ID,
		}, nil
	}

	created, err := d.unifi.CreateNetwork(ctx, payload)
	if err != nil {
		return unifi.RowAssessment{}, fmt.Errorf("create UniFi VPN client: %w", err)
	}
	if err := unifi.VerifyEcho(payload, created); err != nil {
		return unifi.RowAssessment{}, err
	}
	assessment, err := unifi.AssessRow(created)
	if err != nil {
		return unifi.RowAssessment{}, fmt.Errorf("assess created UniFi VPN client: %w", err)
	}

	now := d.now()
	d.mu.Lock()
	d.snap.TargetID = assessment.ID
	d.snap.TargetClient = assessment.Name
	d.snap.TargetMode = assessment.Mode
	d.snap.TargetMissing = false
	d.snap.CurrentServerCN = prov.Server.CN
	d.snap.CurrentEndpoint = endpoint
	d.snap.CurrentPeerIP = prov.Peer.PeerIP
	d.snap.CurrentRegion = prov.Region.ID
	d.snap.LastRotationAt = now
	d.snap.LastRotationReason = reason
	d.snap.LastRotationError = ""
	d.snap.LastPollError = ""
	d.snap.ConsecutiveFailures = 0
	d.snap.NextRefreshAt = now.Add(d.cfg.RefreshInterval)
	d.lastRxBytes = nil
	d.lastRxChangeAt = time.Time{}
	d.appendEventLocked("info", fmt.Sprintf("Created WireGuard client %q (%s) on %s; attach Policy-Based Routes in UniFi Network to route traffic.",
		assessment.Name, assessment.ID, prov.Server.CN))
	d.mu.Unlock()

	select {
	case d.refreshResetCh <- struct{}{}:
	default:
	}

	d.logger.Info("WireGuard VPN client created on UniFi",
		"client", assessment.Name,
		"id", assessment.ID,
		"mode", assessment.Mode,
		"region", prov.Region.ID,
		"server", prov.Server.CN,
		"endpoint", endpoint,
		"peer_ip", prov.Peer.PeerIP)
	return assessment, nil
}

// TriggerRotate runs a single full PIA provision + UniFi update cycle.
// It is safe for concurrent callers; if a rotation is already active, ErrRotationInProgress is returned.
func (d *Daemon) TriggerRotate(ctx context.Context, reason string) error {
	return d.rotate(ctx, reason, false)
}

// RotateOnce executes a single rotation cycle (supporting dryRun for -once -dry-run).
func (d *Daemon) RotateOnce(ctx context.Context, reason string, dryRun bool) ([]string, error) {
	var changes []string
	err := d.rotateWithCapture(ctx, reason, dryRun, &changes)
	return changes, err
}

func (d *Daemon) rotate(ctx context.Context, reason string, dryRun bool) error {
	return d.rotateWithCapture(ctx, reason, dryRun, nil)
}

func (d *Daemon) rotateWithCapture(ctx context.Context, reason string, dryRun bool, outChanges *[]string) error {
	if !d.rotateMu.TryLock() {
		return ErrRotationInProgress
	}
	defer d.rotateMu.Unlock()

	now := d.now()
	d.mu.Lock()
	d.snap.Rotating = true
	d.lastRotationAttempt = now
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.snap.Rotating = false
		d.mu.Unlock()
	}()

	d.logger.Info("starting WireGuard rotation", "reason", reason, "dry_run", dryRun, "client", d.cfg.UniFiVPNClient)
	d.recordEvent("info", fmt.Sprintf("rotation started (%s)", reason))

	err := d.performRotate(ctx, reason, dryRun, outChanges)
	if err != nil {
		d.mu.Lock()
		d.snap.LastRotationError = err.Error()
		d.snap.LastRotationReason = reason
		clientName := d.snap.TargetClient
		notifyErr := !dryRun && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
		if notifyErr {
			d.alertedOutage = true
		}
		d.appendEventLocked("error", fmt.Sprintf("rotation failed (%s): %s", reason, err.Error()))
		d.mu.Unlock()
		if notifyErr {
			kind := notify.EventRotationFailed
			title := "WireGuard rotation failed"
			msg := fmt.Sprintf("Client %q (%s): %s", clientName, reason, err.Error())
			if isCertError(err) {
				kind = notify.EventCertMismatch
				title = "UniFi TLS certificate verification failed"
				msg = fmt.Sprintf("Client %q: %s. Re-run -diagnose and update UNIFI_CERT_SHA256 or UNIFI_CA_CERT_PATH.", clientName, err.Error())
			}
			d.sendNotification(ctx, notify.Event{
				Kind:     kind,
				Severity: "error",
				Title:    title,
				Message:  msg,
				Client:   clientName,
			})
		}
		return err
	}
	return nil
}

func (d *Daemon) performRotate(ctx context.Context, reason string, dryRun bool, outChanges *[]string) error {
	maxAttempts := 1
	verify := !dryRun && d.cfg.RotateVerifyTimeout > 0
	if verify {
		maxAttempts = maxVerifyFailoverAttempts
	}

	var lastStatus string
	var lastServerCN string
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		networks, err := d.unifi.ListNetworks(ctx)
		if err != nil {
			return fmt.Errorf("list UniFi networks: %w", err)
		}
		entry, err := unifi.FindWireGuardClient(networks, d.cfg.UniFiVPNClient)
		if err != nil {
			if errors.Is(err, unifi.ErrClientNotFound) && d.cfg.UniFiAutoCreateClient {
				created, cErr := d.createClientUnlocked(ctx, reason, dryRun)
				if cErr != nil {
					return cErr
				}
				if outChanges != nil {
					*outChanges = []string{fmt.Sprintf("create wireguard-client %q (mode=file, region=%s, endpoint=%s)", created.Name, created.CurrentRegion, created.CurrentEndpoint)}
				}
				return nil
			}
			return err
		}
		assessment, err := unifi.AssessRow(entry)
		if err != nil {
			return err
		}

		dns := d.cfg.PIADNS
		if !d.cfg.PIADNSExplicit && assessment.ExistingDNS != "" {
			dns = assessment.ExistingDNS
		}

		regions := rotateRegions(d.cfg.PIARegions, attempt)
		prov, err := d.pia.Provision(ctx, d.cfg.PIAUsername, d.cfg.PIAPassword, regions)
		if err != nil {
			return fmt.Errorf("provision PIA WireGuard: %w", err)
		}

		conf := pia.BuildConfigWithServer(prov.Keys, prov.Peer, dns, prov.Region.Name, prov.Server.CN)
		next, changes, err := unifi.PatchRow(entry, prov.Keys, prov.Peer, conf, prov.Region.ID)
		if err != nil {
			return fmt.Errorf("patch UniFi row: %w", err)
		}
		if outChanges != nil {
			*outChanges = changes
		}

		if dryRun {
			d.logger.Info("dry run complete; UniFi not modified",
				"client", assessment.Name,
				"mode", assessment.Mode,
				"server", prov.Server.CN,
				"endpoint", fmt.Sprintf("%s:%d", prov.Peer.ServerIP, prov.Peer.ServerPort),
				"changes", changes)
			d.recordEvent("info", fmt.Sprintf("dry run prepared %s (%s)", prov.Server.CN, prov.Region.ID))
			return nil
		}

		stored, err := d.unifi.UpdateNetwork(ctx, assessment.ID, next)
		if err != nil {
			return fmt.Errorf("update UniFi VPN client: %w", err)
		}
		if err := unifi.VerifyEcho(next, stored); err != nil {
			return err
		}

		endpoint := fmt.Sprintf("%s:%d", prov.Peer.ServerIP, prov.Peer.ServerPort)
		d.mu.Lock()
		d.snap.TargetID = assessment.ID
		d.snap.TargetClient = assessment.Name
		d.snap.TargetMode = assessment.Mode
		d.snap.CurrentServerCN = prov.Server.CN
		d.snap.CurrentEndpoint = endpoint
		d.snap.CurrentPeerIP = prov.Peer.PeerIP
		d.snap.CurrentRegion = prov.Region.ID
		d.mu.Unlock()

		if verify {
			connected, status, err := d.verifyTunnelConnected(ctx, assessment.ID)
			if err != nil {
				return err
			}
			lastStatus = status
			lastServerCN = prov.Server.CN
			if !connected {
				if attempt+1 < maxAttempts {
					msg := fmt.Sprintf("tunnel %s after %s on %s; failing over (attempt %d/%d)", status, d.cfg.RotateVerifyTimeout, prov.Server.CN, attempt+1, maxAttempts)
					d.logger.Warn("post-rotation verification failed; retrying", "client", assessment.Name, "server", prov.Server.CN, "status", status, "attempt", attempt+1, "max_attempts", maxAttempts)
					d.recordEvent("warn", msg)
					continue
				}
				return fmt.Errorf("tunnel did not reach CONNECTED after %d attempt(s) (last status: %s on %s)", maxAttempts, lastStatus, lastServerCN)
			}
		}

		now := d.now()
		d.mu.Lock()
		hadOutage := d.alertedOutage
		d.alertedOutage = false
		d.snap.LastRotationAt = now
		d.snap.LastRotationReason = reason
		d.snap.LastRotationError = ""
		d.snap.ConsecutiveFailures = 0
		d.snap.NextRefreshAt = now.Add(d.cfg.RefreshInterval)
		d.lastRxBytes = nil
		d.lastRxChangeAt = time.Time{}
		d.appendEventLocked("info", fmt.Sprintf("rotated to %s (%s, %s)", prov.Server.CN, endpoint, reason))
		d.mu.Unlock()

		if reason == "health_failure" || hadOutage {
			d.sendNotification(ctx, notify.Event{
				Kind:     notify.EventSelfHealed,
				Severity: "info",
				Title:    "WireGuard tunnel self-healed",
				Message:  fmt.Sprintf("Client %q rotated to %s (%s, %s).", assessment.Name, prov.Server.CN, endpoint, reason),
				Client:   assessment.Name,
			})
		}

		select {
		case d.refreshResetCh <- struct{}{}:
		default:
		}

		d.logger.Info("WireGuard rotation completed",
			"client", assessment.Name,
			"mode", assessment.Mode,
			"region", prov.Region.ID,
			"server", prov.Server.CN,
			"endpoint", endpoint,
			"peer_ip", prov.Peer.PeerIP,
			"attempt", attempt+1,
			"changes", changes)
		return nil
	}
	return fmt.Errorf("tunnel did not reach CONNECTED after %d attempt(s) (last status: %s on %s)", maxAttempts, lastStatus, lastServerCN)
}

func (d *Daemon) verifyTunnelConnected(ctx context.Context, targetID string) (bool, string, error) {
	interval := d.verifyPollInterval
	if interval <= 0 {
		interval = defaultVerifyPollInterval
	}
	deadline := d.now().Add(d.cfg.RotateVerifyTimeout)
	lastStatus := "UNKNOWN"

	for {
		remaining := deadline.Sub(d.now())
		if remaining <= 0 {
			return false, lastStatus, nil
		}
		wait := interval
		if remaining < wait {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false, lastStatus, ctx.Err()
		case <-timer.C:
		}

		conns, err := d.unifi.VPNConnections(ctx)
		if err != nil {
			d.logger.Warn("post-rotation VPN status poll failed", "error", err)
			continue
		}
		var matched *unifi.VPNConnection
		for i := range conns {
			if conns[i].NetworkID == targetID {
				matched = &conns[i]
				break
			}
		}
		if matched == nil {
			lastStatus = "MISSING"
			continue
		}
		status := strings.ToUpper(strings.TrimSpace(matched.Status))
		if status == "" {
			status = "UNKNOWN"
		}
		lastStatus = status
		if status == "CONNECTED" {
			now := d.now()
			d.mu.Lock()
			d.snap.LastPollAt = now
			d.snap.LastPollError = ""
			d.snap.TunnelStatus = "CONNECTED"
			d.snap.TunnelNotes = append([]string(nil), matched.Notes...)
			if matched.RxBytes != nil {
				v := *matched.RxBytes
				d.snap.RxBytes = &v
			} else {
				d.snap.RxBytes = nil
			}
			if matched.TxBytes != nil {
				v := *matched.TxBytes
				d.snap.TxBytes = &v
			} else {
				d.snap.TxBytes = nil
			}
			d.mu.Unlock()
			return true, "CONNECTED", nil
		}
	}
}

func rotateRegions(regions []string, shift int) []string {
	if len(regions) == 0 {
		return nil
	}
	out := make([]string, len(regions))
	offset := shift % len(regions)
	for i := range regions {
		out[i] = regions[(i+offset)%len(regions)]
	}
	return out
}

func (d *Daemon) recordEvent(level, msg string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.appendEventLocked(level, msg)
}

func (d *Daemon) appendEventLocked(level, msg string) {
	evt := Event{At: d.now(), Level: level, Message: msg}
	d.snap.Events = append([]Event{evt}, d.snap.Events...)
	if len(d.snap.Events) > maxEvents {
		d.snap.Events = d.snap.Events[:maxEvents]
	}
}

func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

func (d *Daemon) sendNotification(ctx context.Context, evt notify.Event) {
	d.mu.RLock()
	notifier := d.notifier
	d.mu.RUnlock()
	if notifier == nil {
		return
	}
	if evt.Timestamp.IsZero() {
		evt.Timestamp = d.now().UTC()
	}
	nctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := notifier.Send(nctx, evt); err != nil {
		d.logger.Warn("failed to send notification", "kind", evt.Kind, "error", err)
	}
}

func isCertError(err error) bool {
	if err == nil {
		return false
	}
	var (
		unknownAuth x509.UnknownAuthorityError
		hostErr     x509.HostnameError
		invalidErr  x509.CertificateInvalidError
	)
	if errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &invalidErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "certificate") || strings.Contains(msg, "x509")
}
