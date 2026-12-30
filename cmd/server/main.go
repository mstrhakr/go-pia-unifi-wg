package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/config"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/notify"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/pia"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/unifi"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/watchdog"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/web"
)

var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "check the running service and exit")
	showVersion := flag.Bool("version", false, "print build version and exit")
	initConf := flag.Bool("init-conf", false, "print a valid throwaway WireGuard .conf for initial UniFi VPN client setup and exit")
	initClient := flag.Bool("init-client", false, "create a new file-mode WireGuard VPN client on UniFi populated with live PIA credentials and exit")
	listRegions := flag.Bool("list-regions", false, "fetch and print available PIA WireGuard regions and exit")
	diagnose := flag.Bool("diagnose", false, "inspect UniFi TLS cert, API key, WireGuard clients, and vpn/connections schema without modifying anything")
	once := flag.Bool("once", false, "run a single rotation cycle and exit")
	dryRun := flag.Bool("dry-run", false, "when used with -once or -init-client, register with PIA and print redacted UniFi changes without writing")
	flag.Parse()

	if *showVersion {
		fmt.Printf("%s commit=%s built=%s\n", version, commit, date)
		return
	}

	if *initConf {
		dns := strings.TrimSpace(os.Getenv("PIA_DNS"))
		if dns == "" {
			dns = config.DefaultPIADNS
		} else {
			if err := validateIPv4List(dns); err != nil {
				slog.Error("invalid PIA_DNS", "error", err)
				os.Exit(1)
			}
		}
		conf, err := generateInitConf(dns)
		if err != nil {
			slog.Error("failed to generate bootstrap config", "error", err)
			os.Exit(1)
		}
		fmt.Print(conf)
		return
	}

	if *listRegions {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := writeRegionList(ctx, os.Stdout, pia.NewClient(20*time.Second)); err != nil {
			slog.Error("failed to list PIA regions", "error", err)
			os.Exit(1)
		}
		return
	}

	if *healthcheck {
		cfg, err := config.LoadServerOnly()
		if err != nil {
			slog.Error("configuration failed", "error", err)
			os.Exit(1)
		}
		if err := checkHealth(cfg.Addr); err != nil {
			slog.Error("healthcheck failed", "error", err)
			os.Exit(1)
		}
		return
	}

	var (
		cfg config.Config
		err error
	)
	switch {
	case *diagnose:
		cfg, err = config.Load(config.ModeDiagnose)
	case *once || *initClient:
		cfg, err = config.Load(config.ModeOnce)
	default:
		cfg, err = config.LoadDaemon()
	}
	if err != nil {
		slog.Error("configuration failed", "error", err)
		os.Exit(1)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch {
	case *diagnose:
		err = runDiagnose(ctx, cfg)
	case *initClient:
		err = runInitClient(ctx, cfg, logger, *dryRun)
	case *once:
		err = runOnce(ctx, cfg, logger, *dryRun)
	default:
		err = runDaemon(ctx, cfg, logger)
	}

	if err != nil {
		logger.Error("exit with error", "error", err)
		os.Exit(1)
	}
}

func runDiagnose(ctx context.Context, cfg config.Config) error {
	fmt.Printf("Probing TLS certificate at %s ...\n", cfg.UniFiURL)
	cert, err := unifi.ProbeCertificate(ctx, cfg.UniFiURL, 10*time.Second)
	if err != nil {
		return err
	}
	fmt.Printf("  Subject:     %s\n", cert.Subject)
	fmt.Printf("  Issuer:      %s\n", cert.Issuer)
	fmt.Printf("  Self-Signed: %v (IsCA=%v)\n", cert.SelfSigned, cert.IsCA)
	fmt.Printf("  DNS Names:   %s\n", strings.Join(cert.DNSNames, ", "))
	fmt.Printf("  IP SANs:     %s\n", strings.Join(cert.IPAddresses, ", "))
	fmt.Printf("  Valid:       %s to %s\n", cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339))
	fmt.Printf("  SHA-256:     %s\n", cert.SHA256)
	if cfg.UniFiCACertPath == "" && cfg.UniFiCertSHA256 == "" && cert.SelfSigned {
		fmt.Printf("\nTIP: Pin this self-signed certificate by setting:\n  UNIFI_CERT_SHA256=%s\n", cert.SHA256)
		return nil
	}

	client, err := newUniFiClient(cfg)
	if err != nil {
		return err
	}
	fmt.Println("\nChecking X-API-KEY against /integration/v1/info ...")
	appVer, err := client.Info(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("  OK (applicationVersion=%s)\n", appVer)

	fmt.Println("\nListing WireGuard VPN clients from rest/networkconf ...")
	networks, err := client.ListNetworks(ctx)
	if err != nil {
		return err
	}
	found := 0
	for _, row := range networks {
		purpose, _ := row["purpose"].(string)
		vpnType, _ := row["vpn_type"].(string)
		if purpose != "vpn-client" || vpnType != "wireguard-client" {
			continue
		}
		found++
		redacted := unifi.RedactRow(row)
		out, _ := json.MarshalIndent(redacted, "  ", "  ")
		fmt.Printf("\n  Client #%d:\n  %s\n", found, string(out))
		if assessment, err := unifi.AssessRow(row); err != nil {
			fmt.Printf("  Assessment: UNSAFE TO UPDATE (%v)\n", err)
		} else {
			fmt.Printf("  Assessment: OK (id=%s mode=%s enabled=%v existing_dns=%q)\n",
				assessment.ID, assessment.Mode, assessment.Enabled, assessment.ExistingDNS)
		}
	}
	if found == 0 {
		fmt.Println("  No WireGuard VPN clients found on this site.")
	}

	fmt.Println("\nPolling /v2/api/site/" + cfg.UniFiSite + "/vpn/connections ...")
	conns, err := client.VPNConnections(ctx)
	if err != nil {
		return err
	}
	if len(conns) == 0 {
		fmt.Println("  (no active entries returned)")
	}
	for _, c := range conns {
		sort.Strings(c.RawKeys)
		fmt.Printf("  network_id=%s status=%s type=%s notes=%v rx_bytes=%v tx_bytes=%v keys=%v\n",
			c.NetworkID, c.Status, c.Type, c.Notes, ptrVal(c.RxBytes), ptrVal(c.TxBytes), c.RawKeys)
	}
	return nil
}

func runOnce(ctx context.Context, cfg config.Config, logger *slog.Logger, dryRun bool) error {
	uniFiClient, err := newUniFiClient(cfg)
	if err != nil {
		return err
	}
	piaClient := pia.NewClient(cfg.HTTPTimeout)
	d := watchdog.New(cfg, piaClient, uniFiClient, logger)
	if !dryRun {
		if err := attachNotifier(d, cfg, logger); err != nil {
			return err
		}
	}
	changes, err := d.RotateOnce(ctx, "once", dryRun)
	if err != nil {
		return err
	}
	if dryRun {
		fmt.Println("Dry run succeeded (UniFi was not modified). Planned changes:")
		for _, ch := range changes {
			fmt.Println("  -", ch)
		}
	} else {
		fmt.Println("Rotation succeeded.")
	}
	return nil
}

func runInitClient(ctx context.Context, cfg config.Config, logger *slog.Logger, dryRun bool) error {
	uniFiClient, err := newUniFiClient(cfg)
	if err != nil {
		return err
	}
	networks, err := uniFiClient.ListNetworks(ctx)
	if err != nil {
		return fmt.Errorf("list UniFi networks: %w", err)
	}
	if existing, err := unifi.FindWireGuardClient(networks, cfg.UniFiVPNClient); err == nil {
		if a, aErr := unifi.AssessRow(existing); aErr == nil {
			fmt.Printf("WireGuard VPN client %q already exists (id=%s, mode=%s, enabled=%v). No duplicate created.\n",
				a.Name, a.ID, a.Mode, a.Enabled)
		} else {
			fmt.Printf("WireGuard VPN client %q already exists (assessment warning: %v). No duplicate created.\n",
				cfg.UniFiVPNClient, aErr)
		}
		return nil
	} else if !errors.Is(err, unifi.ErrClientNotFound) {
		return err
	}

	piaClient := pia.NewClient(cfg.HTTPTimeout)
	d := watchdog.New(cfg, piaClient, uniFiClient, logger)
	assessment, err := d.CreateClient(ctx, "init-client", dryRun)
	if err != nil {
		return err
	}
	if dryRun {
		fmt.Printf("Dry run succeeded (UniFi was not modified). Would create WireGuard client %q (mode=file, region=%s, server=%s, endpoint=%s).\n",
			assessment.Name, assessment.CurrentRegion, assessment.CurrentServerCN, assessment.CurrentEndpoint)
		return nil
	}
	fmt.Printf("Created WireGuard VPN client %q (id=%s, mode=%s, server=%s, endpoint=%s).\n",
		assessment.Name, assessment.ID, assessment.Mode, assessment.CurrentServerCN, assessment.CurrentEndpoint)
	fmt.Println("Reminder: attach any desired Policy-Based Routes under UniFi Network -> Settings -> Routing -> Policy-Based Routes.")
	return nil
}

func runDaemon(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	var (
		handler    http.Handler
		daemonDone chan struct{}
		controller *daemonController
	)

	switch {
	case cfg.DemoMode:
		logger.Info("starting in DEMO_MODE with deterministic in-memory backends")
		piaClient, uniFiClient := newDemoBackends()
		daemon := watchdog.New(cfg, piaClient, uniFiClient, logger)
		// Perform one initial sync so the dashboard opens with populated server/endpoint fields.
		_ = daemon.TriggerRotate(ctx, "startup")
		daemonDone = make(chan struct{})
		go func() {
			defer close(daemonDone)
			daemon.Run(ctx)
		}()
		handler = web.Handler(daemon.Snapshot, daemon.TriggerRotate)

	case !cfg.IsConfigured():
		var setupBackend *web.SetupBackend
		if cfg.DemoSetup {
			logger.Info("starting in DEMO_SETUP mode with deterministic Setup Wizard backends", "config_file", cfg.ConfigFile)
			controller = newDaemonController(ctx, cfg, logger, func(c config.Config) (watchdog.PIAClient, watchdog.UniFiClient, error) {
				p, u := newDemoBackendsFor(c.UniFiVPNClient)
				return p, u, nil
			}, true)
			setupBackend = newDemoSetupBackend(cfg, controller)
		} else {
			logger.Warn("starting in unconfigured standby mode; open the web Setup Wizard or set required env vars",
				"missing", cfg.Missing, "config_file", cfg.ConfigFile)
			controller = newDaemonController(ctx, cfg, logger, func(c config.Config) (watchdog.PIAClient, watchdog.UniFiClient, error) {
				u, err := newUniFiClient(c)
				if err != nil {
					return nil, nil, err
				}
				return pia.NewClient(c.HTTPTimeout), u, nil
			}, cfg.SyncOnStartup)
			setupBackend = newRealSetupBackend(cfg, controller)
		}
		handler = web.HandlerWithOptions(web.HandlerOptions{
			State:        controller.Snapshot,
			Rotate:       controller.TriggerRotate,
			CreateClient: controller.CreateClient,
			Setup:        setupBackend,
		})

	default:
		uniFiClient, err := newUniFiClient(cfg)
		if err != nil {
			return err
		}
		piaClient := pia.NewClient(cfg.HTTPTimeout)
		daemon := watchdog.New(cfg, piaClient, uniFiClient, logger)
		if err := attachNotifier(daemon, cfg, logger); err != nil {
			return err
		}
		daemonDone = make(chan struct{})
		go func() {
			defer close(daemonDone)
			daemon.Run(ctx)
		}()
		handler = web.HandlerWithOptions(web.HandlerOptions{
			State:  daemon.Snapshot,
			Rotate: daemon.TriggerRotate,
			CreateClient: func(ctx context.Context) error {
				_, err := daemon.CreateClient(ctx, "manual_create", false)
				return err
			},
		})
	}

	server := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.ListenAndServe() }()
	logger.Info("daemon starting", "addr", cfg.Addr, "client", cfg.UniFiVPNClient, "regions", cfg.PIARegions, "demo", cfg.DemoMode, "demo_setup", cfg.DemoSetup, "configured", cfg.IsConfigured())

	select {
	case err := <-serverErr:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return fmt.Errorf("shutdown: %w", err)
		}
		if err := <-serverErr; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		if daemonDone != nil {
			<-daemonDone
		}
		if controller != nil {
			controller.Wait()
		}
		logger.Info("daemon stopped")
		return nil
	}
}

func newUniFiClient(cfg config.Config) (*unifi.Client, error) {
	return unifi.NewClient(unifi.Options{
		BaseURL:    cfg.UniFiURL,
		APIKey:     cfg.UniFiAPIKey,
		Site:       cfg.UniFiSite,
		SelfHosted: cfg.UniFiSelfHosted,
		CertPath:   cfg.UniFiCACertPath,
		CertSHA256: cfg.UniFiCertSHA256,
		Timeout:    cfg.HTTPTimeout,
	})
}

func attachNotifier(d *watchdog.Daemon, cfg config.Config, logger *slog.Logger) error {
	if cfg.NotifyURL == "" {
		return nil
	}
	sender, err := notify.NewSender(notify.Options{
		URL:      cfg.NotifyURL,
		Format:   cfg.NotifyFormat,
		Cooldown: cfg.NotifyCooldown,
		Timeout:  cfg.HTTPTimeout,
	})
	if err != nil {
		return err
	}
	d.SetNotifier(sender)
	logger.Info("webhook notifications enabled", "notify_format", sender.Format(), "cooldown", cfg.NotifyCooldown)
	return nil
}

func checkHealth(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health check returned HTTP %d", response.StatusCode)
	}
	return nil
}

func ptrVal(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func generateInitConf(dns string) (string, error) {
	clientKeys, err := pia.GenerateKeyPair()
	if err != nil {
		return "", err
	}
	peerKeys, err := pia.GenerateKeyPair()
	if err != nil {
		return "", err
	}
	placeholder := pia.AddKeyResult{
		PeerIP:     "10.0.0.2",
		ServerKey:  peerKeys.PublicKey,
		ServerIP:   "198.51.100.1",
		ServerPort: pia.DefaultWireGuardPort,
	}
	return pia.BuildConfig(clientKeys, placeholder, dns, "Bootstrap Placeholder (replaced on first container sync)"), nil
}

func validateIPv4List(raw string) error {
	parts := strings.Split(raw, ",")
	if len(parts) == 0 {
		return errors.New("must contain at least one IPv4 address")
	}
	for _, p := range parts {
		ip := net.ParseIP(strings.TrimSpace(p))
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("%q is not a valid IPv4 address", strings.TrimSpace(p))
		}
	}
	return nil
}

func writeRegionList(ctx context.Context, w io.Writer, client *pia.Client) error {
	list, err := client.FetchServerList(ctx)
	if err != nil {
		return err
	}
	regions := append([]pia.Region(nil), list.Regions...)
	sort.Slice(regions, func(i, j int) bool {
		return regions[i].ID < regions[j].ID
	})
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tNAME\tCOUNTRY\tSERVERS\tPORT_FORWARD\tGEO"); err != nil {
		return err
	}
	for _, r := range regions {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%t\t%t\n", r.ID, r.Name, r.Country, len(r.Servers), r.PortForward, r.Geo); err != nil {
			return err
		}
	}
	return tw.Flush()
}
