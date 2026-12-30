package pia

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultTokenURL      = "https://www.privateinternetaccess.com/api/client/v2/token"
	DefaultServerListURL = "https://serverlist.piaservers.net/vpninfo/servers/v6"
	DefaultWireGuardPort = 1337
	maxResponseBytes     = 4 * 1024 * 1024
	maxRegisterAttempts  = 3
)

//go:embed ca.rsa.4096.crt
var embeddedPIACAPEM []byte

// EmbeddedCAPEM returns PIA's bundled RSA-4096 root certificate in PEM format.
func EmbeddedCAPEM() []byte {
	out := make([]byte, len(embeddedPIACAPEM))
	copy(out, embeddedPIACAPEM)
	return out
}

// WireGuardServer describes a single PIA WireGuard key-registration endpoint.
type WireGuardServer struct {
	IP string
	CN string
}

// Region represents a PIA region with at least one verified WireGuard endpoint.
type Region struct {
	ID          string
	Name        string
	Country     string
	PortForward bool
	Geo         bool
	Servers     []WireGuardServer
}

// ServerList contains parsed regions and the WireGuard registration port.
type ServerList struct {
	WireGuardPort int
	Regions       []Region
}

// AddKeyResult holds the validated response from /addKey.
type AddKeyResult struct {
	PeerIP     string
	ServerKey  string
	ServerIP   string
	ServerPort int
}

// ProvisionResult contains everything needed to update a UniFi WireGuard client.
type ProvisionResult struct {
	Region Region
	Server WireGuardServer
	Keys   KeyPair
	Peer   AddKeyResult
}

// Client talks to PIA's token, serverlist, and key-registration endpoints.
type Client struct {
	TokenURL      string
	ServerListURL string
	CACertPEM     []byte
	HTTPClient    *http.Client
	Timeout       time.Duration
	// AddKeyDialAddr overrides the TCP dial destination when testing against loopback servers.
	AddKeyDialAddr string
	RandPerm       func(n int) []int
}

// NewClient constructs a PIA API client pinned to PIA's embedded CA certificate.
func NewClient(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &Client{
		TokenURL:      DefaultTokenURL,
		ServerListURL: DefaultServerListURL,
		CACertPEM:     embeddedPIACAPEM,
		HTTPClient:    &http.Client{Timeout: timeout},
		Timeout:       timeout,
		RandPerm:      cryptoPerm,
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &http.Client{Timeout: timeout}
}

// Login exchanges PIA username and password for a ~24h session token.
func (c *Client) Login(ctx context.Context, username, password string) (string, error) {
	if username == "" || password == "" {
		return "", errors.New("PIA username and password are required")
	}
	endpoint := c.TokenURL
	if endpoint == "" {
		endpoint = DefaultTokenURL
	}
	body, err := json.Marshal(struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{Username: username, Password: password})
	if err != nil {
		return "", fmt.Errorf("encode login request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build login request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("PIA login request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := readBounded(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read PIA login response: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("PIA rejected credentials (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("PIA login returned HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(respBody, &payload); err != nil {
		return "", fmt.Errorf("parse PIA login response: %w", err)
	}
	if payload.Token == "" {
		return "", errors.New("PIA login response contained no token")
	}
	return payload.Token, nil
}

// FetchServerList downloads and parses PIA's v6 server list (line 1 JSON only).
func (c *Client) FetchServerList(ctx context.Context) (*ServerList, error) {
	endpoint := c.ServerListURL
	if endpoint == "" {
		endpoint = DefaultServerListURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build server list request: %w", err)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch PIA server list: %w", err)
	}
	defer resp.Body.Close()

	body, err := readBounded(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read PIA server list: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("PIA server list returned HTTP %d", resp.StatusCode)
	}
	return ParseServerList(body)
}

// ParseServerList extracts line 1 JSON from PIA's signed v6 server list format.
func ParseServerList(raw []byte) (*ServerList, error) {
	firstLine := string(raw)
	if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
		firstLine = firstLine[:idx]
	}
	firstLine = strings.TrimSpace(strings.TrimSuffix(firstLine, "\r"))
	if firstLine == "" {
		return nil, errors.New("PIA server list was empty")
	}
	if !strings.HasPrefix(firstLine, "{") {
		lower := strings.ToLower(firstLine)
		if strings.HasPrefix(lower, "<!doctype") || strings.HasPrefix(lower, "<html") {
			return nil, errors.New("received HTML page instead of PIA server list")
		}
		return nil, errors.New("PIA server list was not in expected JSON format")
	}

	var doc struct {
		Groups struct {
			WG []struct {
				Ports []int `json:"ports"`
			} `json:"wg"`
		} `json:"groups"`
		Regions []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Country     string `json:"country"`
			PortForward bool   `json:"port_forward"`
			Geo         bool   `json:"geo"`
			Servers     struct {
				WG []struct {
					IP string `json:"ip"`
					CN string `json:"cn"`
				} `json:"wg"`
			} `json:"servers"`
		} `json:"regions"`
	}
	if err := json.Unmarshal([]byte(firstLine), &doc); err != nil {
		return nil, fmt.Errorf("parse PIA server list JSON: %w", err)
	}
	if doc.Regions == nil {
		return nil, errors.New("PIA server list JSON missing regions array")
	}

	port := DefaultWireGuardPort
	if len(doc.Groups.WG) > 0 && len(doc.Groups.WG[0].Ports) > 0 && IsValidPort(doc.Groups.WG[0].Ports[0]) {
		port = doc.Groups.WG[0].Ports[0]
	}

	regions := make([]Region, 0, len(doc.Regions))
	for _, r := range doc.Regions {
		if r.ID == "" || r.Name == "" {
			continue
		}
		var servers []WireGuardServer
		for _, s := range r.Servers.WG {
			if IsIPv4(s.IP) && IsHostname(s.CN) {
				servers = append(servers, WireGuardServer{IP: s.IP, CN: s.CN})
			}
		}
		if len(servers) == 0 {
			continue
		}
		regions = append(regions, Region{
			ID:          r.ID,
			Name:        r.Name,
			Country:     r.Country,
			PortForward: r.PortForward,
			Geo:         r.Geo,
			Servers:     servers,
		})
	}
	if len(regions) == 0 {
		return nil, errors.New("PIA server list contained no usable WireGuard regions")
	}
	return &ServerList{WireGuardPort: port, Regions: regions}, nil
}

// AddKey registers a WireGuard public key directly against server.IP while verifying
// the TLS certificate against PIA's pinned CA and server.CN.
func (c *Client) AddKey(ctx context.Context, token, pubKey string, server WireGuardServer, port int) (AddKeyResult, error) {
	if token == "" {
		return AddKeyResult{}, errors.New("PIA token is required")
	}
	if !IsBase64Key(pubKey) {
		return AddKeyResult{}, errors.New("invalid WireGuard public key")
	}
	if !IsHostname(server.CN) || !IsIPv4(server.IP) {
		return AddKeyResult{}, errors.New("PIA server missing valid CN or IPv4 address")
	}
	if !IsValidPort(port) {
		port = DefaultWireGuardPort
	}

	caPEM := c.CACertPEM
	if len(caPEM) == 0 {
		caPEM = embeddedPIACAPEM
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return AddKeyResult{}, errors.New("failed to parse PIA CA certificate PEM")
	}

	dialAddr := c.AddKeyDialAddr
	if dialAddr == "" {
		dialAddr = net.JoinHostPort(server.IP, strconv.Itoa(port))
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
			ServerName: server.CN,
		},
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, dialAddr)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	client := &http.Client{Transport: transport, Timeout: timeout}

	query := url.Values{}
	query.Set("pt", token)
	query.Set("pubkey", pubKey)
	endpoint := fmt.Sprintf("https://%s:%d/addKey?%s", server.CN, port, query.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return AddKeyResult{}, fmt.Errorf("build addKey request for %s failed", server.CN)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			return AddKeyResult{}, fmt.Errorf("addKey request to %s failed: %w", server.CN, ue.Err)
		}
		return AddKeyResult{}, fmt.Errorf("addKey request to %s failed", server.CN)
	}
	defer resp.Body.Close()

	body, err := readBounded(resp.Body)
	if err != nil {
		return AddKeyResult{}, fmt.Errorf("read addKey response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return AddKeyResult{}, fmt.Errorf("addKey on %s returned HTTP %d", server.CN, resp.StatusCode)
	}
	return validateAddKey(body)
}

func validateAddKey(raw []byte) (AddKeyResult, error) {
	var resp struct {
		Status     string `json:"status"`
		Message    string `json:"message"`
		PeerIP     string `json:"peer_ip"`
		ServerKey  string `json:"server_key"`
		ServerIP   string `json:"server_ip"`
		ServerPort int    `json:"server_port"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return AddKeyResult{}, fmt.Errorf("parse addKey response: %w", err)
	}
	if resp.Status != "OK" {
		if resp.Message != "" {
			return AddKeyResult{}, fmt.Errorf("PIA rejected key registration: %s", resp.Message)
		}
		return AddKeyResult{}, fmt.Errorf("PIA rejected key registration (status=%q)", resp.Status)
	}
	var invalid []string
	if !IsIPv4(resp.PeerIP) {
		invalid = append(invalid, "peer_ip")
	}
	if !IsBase64Key(resp.ServerKey) {
		invalid = append(invalid, "server_key")
	}
	if !IsIPv4(resp.ServerIP) {
		invalid = append(invalid, "server_ip")
	}
	if !IsValidPort(resp.ServerPort) {
		invalid = append(invalid, "server_port")
	}
	if len(invalid) > 0 {
		return AddKeyResult{}, fmt.Errorf("incomplete addKey response (invalid/missing: %s)", strings.Join(invalid, ", "))
	}
	return AddKeyResult{
		PeerIP:     resp.PeerIP,
		ServerKey:  resp.ServerKey,
		ServerIP:   resp.ServerIP,
		ServerPort: resp.ServerPort,
	}, nil
}

// Provision logs in, fetches the server list, iterates matching regions from regionIDs in priority
// order, generates a fresh X25519 keypair, and registers it with up to 3 candidate servers per region.
func (c *Client) Provision(ctx context.Context, username, password string, regionIDs []string) (*ProvisionResult, error) {
	if len(regionIDs) == 0 {
		return nil, errors.New("at least one PIA region id is required")
	}
	token, err := c.Login(ctx, username, password)
	if err != nil {
		return nil, err
	}
	list, err := c.FetchServerList(ctx)
	if err != nil {
		return nil, err
	}

	regions := findMatchingRegions(list.Regions, regionIDs)
	if len(regions) == 0 {
		return nil, fmt.Errorf("none of the configured PIA regions (%s) are available with WireGuard", strings.Join(regionIDs, ", "))
	}

	permFn := c.RandPerm
	if permFn == nil {
		permFn = cryptoPerm
	}

	totalAttempts := 0
	var lastErr error
	for _, region := range regions {
		order := permFn(len(region.Servers))
		attempts := len(order)
		if attempts > maxRegisterAttempts {
			attempts = maxRegisterAttempts
		}
		for i := 0; i < attempts; i++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			totalAttempts++
			server := region.Servers[order[i]]
			keys, err := GenerateKeyPair()
			if err != nil {
				return nil, err
			}
			peer, err := c.AddKey(ctx, token, keys.PublicKey, server, list.WireGuardPort)
			if err == nil {
				return &ProvisionResult{
					Region: region,
					Server: server,
					Keys:   keys,
					Peer:   peer,
				}, nil
			}
			lastErr = err
		}
	}
	return nil, fmt.Errorf("failed to register key across %d region(s) after %d attempt(s): %w", len(regions), totalAttempts, lastErr)
}

func findMatchingRegions(regions []Region, wanted []string) []Region {
	var matched []Region
	seen := make(map[string]bool, len(wanted))
	for _, id := range wanted {
		if seen[id] {
			continue
		}
		for _, r := range regions {
			if r.ID == id {
				matched = append(matched, r)
				seen[id] = true
				break
			}
		}
	}
	return matched
}

func readBounded(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("response exceeded maximum allowed size")
	}
	return data, nil
}

func cryptoPerm(n int) []int {
	if n <= 0 {
		return nil
	}
	perm := make([]int, n)
	for i := range perm {
		perm[i] = i
	}
	for i := n - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			// If CSPRNG fails, preserve current order rather than falling back to math/rand.
			break
		}
		j := int(jBig.Int64())
		perm[i], perm[j] = perm[j], perm[i]
	}
	return perm
}
