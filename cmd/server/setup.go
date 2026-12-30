package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/config"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/pia"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/unifi"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/web"
)

func newRealSetupBackend(cfg config.Config, controller *daemonController) *web.SetupBackend {
	return &web.SetupBackend{
		ConfigPath:   cfg.ConfigFile,
		IsConfigured: controller.IsConfigured,
		CanPersist:   func() bool { return config.CanWriteConfig(cfg.ConfigFile) },
		ProbeCert: func(ctx context.Context, rawURL string) (*web.CertSummary, error) {
			cert, err := unifi.ProbeCertificate(ctx, rawURL, 10*time.Second)
			if err != nil {
				return nil, err
			}
			return &web.CertSummary{
				Subject:     cert.Subject,
				Issuer:      cert.Issuer,
				SelfSigned:  cert.SelfSigned,
				IsCA:        cert.IsCA,
				DNSNames:    append([]string(nil), cert.DNSNames...),
				IPAddresses: append([]string(nil), cert.IPAddresses...),
				NotBefore:   cert.NotBefore.UTC().Format(time.RFC3339),
				NotAfter:    cert.NotAfter.UTC().Format(time.RFC3339),
				SHA256:      cert.SHA256,
			}, nil
		},
		VerifyUniFi: func(ctx context.Context, rawURL, site string, selfHosted bool, certSHA256, apiKey string) (*web.UniFiVerifyResult, error) {
			client, err := unifi.NewClient(unifi.Options{
				BaseURL:    rawURL,
				APIKey:     apiKey,
				Site:       site,
				SelfHosted: selfHosted,
				CertSHA256: certSHA256,
				Timeout:    cfg.HTTPTimeout,
			})
			if err != nil {
				return nil, err
			}
			appVer, err := client.Info(ctx)
			if err != nil {
				return nil, err
			}
			res := &web.UniFiVerifyResult{ApplicationVersion: appVer}
			if rows, err := client.ListNetworks(ctx); err == nil {
				for _, row := range rows {
					purpose, _ := row["purpose"].(string)
					vpnType, _ := row["vpn_type"].(string)
					if purpose != "vpn-client" || vpnType != "wireguard-client" {
						continue
					}
					id, _ := row["_id"].(string)
					name, _ := row["name"].(string)
					mode, _ := row["wireguard_client_mode"].(string)
					enabled, _ := row["enabled"].(bool)
					res.Clients = append(res.Clients, web.UniFiClientOption{
						ID:      id,
						Name:    name,
						Mode:    mode,
						Enabled: enabled,
					})
				}
			}
			return res, nil
		},
		VerifyPIA: func(ctx context.Context, username, password string) ([]web.RegionOption, error) {
			client := pia.NewClient(cfg.HTTPTimeout)
			if _, err := client.Login(ctx, username, password); err != nil {
				return nil, err
			}
			list, err := client.FetchServerList(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]web.RegionOption, 0, len(list.Regions))
			for _, r := range list.Regions {
				out = append(out, web.RegionOption{
					ID:          r.ID,
					Name:        r.Name,
					Country:     r.Country,
					PortForward: r.PortForward,
					ServerCount: len(r.Servers),
				})
			}
			return out, nil
		},
		CreateUniFiClient: func(ctx context.Context, opts web.CreateClientOptions) (*web.CreateClientResult, error) {
			client, err := unifi.NewClient(unifi.Options{
				BaseURL:    opts.UniFiURL,
				APIKey:     opts.UniFiAPIKey,
				Site:       opts.UniFiSite,
				SelfHosted: opts.UniFiSelfHosted,
				CertSHA256: opts.UniFiCertSHA256,
				Timeout:    cfg.HTTPTimeout,
			})
			if err != nil {
				return nil, err
			}
			networks, err := client.ListNetworks(ctx)
			if err != nil {
				return nil, fmt.Errorf("list UniFi networks: %w", err)
			}
			if _, err := unifi.FindWireGuardClient(networks, opts.ClientName); err == nil {
				return nil, fmt.Errorf("WireGuard VPN client %q already exists", opts.ClientName)
			} else if !errors.Is(err, unifi.ErrClientNotFound) {
				return nil, err
			}
			piaClient := pia.NewClient(cfg.HTTPTimeout)
			prov, err := piaClient.Provision(ctx, opts.PIAUsername, opts.PIAPassword, opts.PIARegions)
			if err != nil {
				return nil, fmt.Errorf("provision PIA WireGuard: %w", err)
			}
			dns := strings.TrimSpace(opts.PIADNS)
			if dns == "" {
				dns = config.DefaultPIADNS
			}
			conf := pia.BuildConfigWithServer(prov.Keys, prov.Peer, dns, prov.Region.Name, prov.Server.CN)
			payload, err := unifi.NewFileModeWireGuardClient(opts.ClientName, conf, pia.ConfigFileName(prov.Region.ID), prov.Peer.PeerIP)
			if err != nil {
				return nil, err
			}
			created, err := client.CreateNetwork(ctx, payload)
			if err != nil {
				return nil, err
			}
			if err := unifi.VerifyEcho(payload, created); err != nil {
				return nil, err
			}
			id, _ := created["_id"].(string)
			name, _ := created["name"].(string)
			return &web.CreateClientResult{
				Client: web.UniFiClientOption{
					ID:      id,
					Name:    name,
					Mode:    "file",
					Enabled: true,
				},
				ServerCN: prov.Server.CN,
				Endpoint: fmt.Sprintf("%s:%d", prov.Peer.ServerIP, prov.Peer.ServerPort),
			}, nil
		},
		SaveAndActivate: func(ctx context.Context, sc config.SavedConfig) error {
			if controller.IsConfigured() {
				return web.ErrSetupAlreadyConfigured()
			}
			fullCfg, err := config.ValidateSavedConfig(sc, os.Getenv)
			if err != nil {
				return err
			}
			fullCfg.ConfigFile = cfg.ConfigFile
			if err := config.SaveConfig(cfg.ConfigFile, sc); err != nil {
				return err
			}
			if err := controller.Activate(fullCfg); err != nil {
				if errors.Is(err, errDaemonAlreadyConfigured) {
					return web.ErrSetupAlreadyConfigured()
				}
				return err
			}
			return nil
		},
	}
}

func newDemoSetupBackend(cfg config.Config, controller *daemonController) *web.SetupBackend {
	existingNames := map[string]bool{
		"PIA WireGuard (Demo)": true,
		"PIA EU West (Demo)":   true,
	}
	return &web.SetupBackend{
		ConfigPath:   cfg.ConfigFile,
		IsConfigured: controller.IsConfigured,
		CanPersist:   func() bool { return config.CanWriteConfig(cfg.ConfigFile) },
		ProbeCert: func(ctx context.Context, rawURL string) (*web.CertSummary, error) {
			return &web.CertSummary{
				Subject:     "CN=UDM-Pro-Demo",
				Issuer:      "CN=UDM-Pro-Demo",
				SelfSigned:  true,
				IsCA:        true,
				DNSNames:    []string{"udm.local"},
				IPAddresses: []string{"192.168.1.1"},
				NotBefore:   "2026-01-01T00:00:00Z",
				NotAfter:    "2030-01-01T00:00:00Z",
				SHA256:      "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99",
			}, nil
		},
		VerifyUniFi: func(ctx context.Context, rawURL, site string, selfHosted bool, certSHA256, apiKey string) (*web.UniFiVerifyResult, error) {
			if apiKey == "" {
				return nil, errors.New("API key is required")
			}
			return &web.UniFiVerifyResult{
				ApplicationVersion: "9.1.120",
				Clients: []web.UniFiClientOption{
					{ID: "demo0001", Name: "PIA WireGuard (Demo)", Mode: "file", Enabled: true},
					{ID: "demo0002", Name: "PIA EU West (Demo)", Mode: "manual", Enabled: false},
				},
			}, nil
		},
		VerifyPIA: func(ctx context.Context, username, password string) ([]web.RegionOption, error) {
			if username == "" || password == "" {
				return nil, errors.New("PIA credentials are required")
			}
			return []web.RegionOption{
				{ID: "us_east", Name: "US East", Country: "US", PortForward: false, ServerCount: 12},
				{ID: "us_west", Name: "US West", Country: "US", PortForward: false, ServerCount: 8},
				{ID: "ca_toronto", Name: "CA Toronto", Country: "CA", PortForward: true, ServerCount: 6},
				{ID: "nl_amsterdam", Name: "Netherlands", Country: "NL", PortForward: true, ServerCount: 9},
			}, nil
		},
		CreateUniFiClient: func(ctx context.Context, opts web.CreateClientOptions) (*web.CreateClientResult, error) {
			name, err := unifi.ValidateClientName(opts.ClientName)
			if err != nil {
				return nil, err
			}
			if existingNames[name] {
				return nil, fmt.Errorf("WireGuard VPN client %q already exists", name)
			}
			existingNames[name] = true
			return &web.CreateClientResult{
				Client: web.UniFiClientOption{
					ID:      "demo-created-001",
					Name:    name,
					Mode:    "file",
					Enabled: true,
				},
				ServerCN: "ca-toronto401.privacy.network",
				Endpoint: "198.51.100.42:1337",
			}, nil
		},
		SaveAndActivate: func(ctx context.Context, sc config.SavedConfig) error {
			if controller.IsConfigured() {
				return web.ErrSetupAlreadyConfigured()
			}
			fullCfg, err := config.ValidateSavedConfig(sc, os.Getenv)
			if err != nil {
				return err
			}
			fullCfg.ConfigFile = cfg.ConfigFile
			fullCfg.RotateVerifyTimeout = 0
			fullCfg.HealthInterval = 30 * time.Second
			if err := config.SaveConfig(cfg.ConfigFile, sc); err != nil {
				return err
			}
			if err := controller.Activate(fullCfg); err != nil {
				if errors.Is(err, errDaemonAlreadyConfigured) {
					return web.ErrSetupAlreadyConfigured()
				}
				return err
			}
			return nil
		},
	}
}
