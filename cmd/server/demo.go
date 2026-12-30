package main

import (
	"context"
	"fmt"
	"sync"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/pia"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/unifi"
)

type demoPIAClient struct {
	mu      sync.Mutex
	counter int
}

func (c *demoPIAClient) Provision(ctx context.Context, username, password string, regionIDs []string) (*pia.ProvisionResult, error) {
	c.mu.Lock()
	idx := c.counter
	c.counter++
	c.mu.Unlock()

	servers := []pia.WireGuardServer{
		{CN: "us-east401.privacy.network", IP: "198.51.100.10"},
		{CN: "us-east402.privacy.network", IP: "198.51.100.20"},
		{CN: "us-east403.privacy.network", IP: "198.51.100.30"},
	}
	server := servers[idx%len(servers)]
	keys, err := pia.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	serverKeys, err := pia.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	return &pia.ProvisionResult{
		Region: pia.Region{ID: "us_east", Name: "US East"},
		Server: server,
		Keys:   keys,
		Peer: pia.AddKeyResult{
			PeerIP:     fmt.Sprintf("10.42.0.%d", 10+(idx%200)),
			ServerKey:  serverKeys.PublicKey,
			ServerIP:   server.IP,
			ServerPort: 1337,
		},
	}, nil
}

type demoUniFiClient struct {
	mu   sync.Mutex
	name string
	row  map[string]any
}

func (c *demoUniFiClient) ListNetworks(ctx context.Context) ([]map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return []map[string]any{c.row}, nil
}

func (c *demoUniFiClient) UpdateNetwork(ctx context.Context, id string, entry map[string]any) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.row = entry
	return entry, nil
}

func (c *demoUniFiClient) CreateNetwork(ctx context.Context, entry map[string]any) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	created := make(map[string]any, len(entry)+1)
	for k, v := range entry {
		created[k] = v
	}
	created["_id"] = "demo-created-001"
	c.row = created
	if name, ok := created["name"].(string); ok && name != "" {
		c.name = name
	}
	return created, nil
}

func (c *demoUniFiClient) VPNConnections(ctx context.Context) ([]unifi.VPNConnection, error) {
	rx := int64(14 * 1024 * 1024)
	tx := int64(3 * 1024 * 1024)
	name := c.name
	if name == "" {
		name = "PIA WireGuard (Demo)"
	}
	return []unifi.VPNConnection{{
		NetworkID: "demo0001",
		Name:      name,
		Type:      "WIREGUARD_CLIENT",
		Status:    "CONNECTED",
		RxBytes:   &rx,
		TxBytes:   &tx,
	}}, nil
}

func newDemoBackends() (*demoPIAClient, *demoUniFiClient) {
	return newDemoBackendsFor("PIA WireGuard (Demo)")
}

func newDemoBackendsFor(clientName string) (*demoPIAClient, *demoUniFiClient) {
	if clientName == "" {
		clientName = "PIA WireGuard (Demo)"
	}
	keys, _ := pia.GenerateKeyPair()
	srvKeys, _ := pia.GenerateKeyPair()
	peer := pia.AddKeyResult{
		PeerIP:     "10.42.0.9",
		ServerKey:  srvKeys.PublicKey,
		ServerIP:   "198.51.100.10",
		ServerPort: 1337,
	}
	return &demoPIAClient{}, &demoUniFiClient{
		name: clientName,
		row: map[string]any{
			"_id":                                 "demo0001",
			"name":                                clientName,
			"purpose":                             "vpn-client",
			"vpn_type":                            "wireguard-client",
			"wireguard_client_mode":               "file",
			"wireguard_client_configuration_file": pia.BuildConfig(keys, peer, "10.0.0.243", "US East"),
			"ip_subnet":                           "10.42.0.9/32",
			"enabled":                             true,
		},
	}
}
