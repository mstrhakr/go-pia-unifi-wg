package unifi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	maxResponseBytes = 8 * 1024 * 1024
	localKeyHint     = "API key must be a local key created on the console (Settings -> Control Plane -> Integrations), not a Site Manager key from unifi.ui.com"
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// VPNConnection mirrors entries returned by GET /v2/api/site/{site}/vpn/connections.
type VPNConnection struct {
	NetworkID string   `json:"network_id"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Status    string   `json:"status"`
	Notes     []string `json:"notes"`
	RxBytes   *int64   `json:"rx_bytes"`
	TxBytes   *int64   `json:"tx_bytes"`
	Uptime    *int64   `json:"uptime"`
	RawKeys   []string `json:"-"`
}

// Client communicates with a UniFi OS console (or self-hosted controller) using X-API-KEY.
type Client struct {
	BaseURL    string
	APIKey     string
	Site       string
	SelfHosted bool
	HTTPClient *http.Client
}

// Options configures a new UniFi API Client.
type Options struct {
	BaseURL    string
	APIKey     string
	Site       string
	SelfHosted bool
	CertPath   string
	CertSHA256 string
	Timeout    time.Duration
}

// NewClient creates a UniFi API Client with pinned TLS verification.
func NewClient(opts Options) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(opts.BaseURL, "/"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid UniFi base URL %q", opts.BaseURL)
	}
	tlsCfg, err := NewTLSConfig(u.Hostname(), opts.CertPath, opts.CertSHA256)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	site := opts.Site
	if site == "" {
		site = "default"
	}
	return &Client{
		BaseURL:    strings.TrimRight(u.String(), "/"),
		APIKey:     opts.APIKey,
		Site:       site,
		SelfHosted: opts.SelfHosted,
		HTTPClient: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:           nil,
				TLSClientConfig: tlsCfg,
			},
		},
	}, nil
}

func (c *Client) prefix() string {
	if c.SelfHosted {
		return ""
	}
	return "/proxy/network"
}

func (c *Client) site() string {
	if c.Site == "" {
		return "default"
	}
	return c.Site
}

// Info queries the official Integration API v1 info endpoint to validate the API key.
func (c *Client) Info(ctx context.Context) (string, error) {
	path := c.prefix() + "/integration/v1/info"
	raw, status, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return "", fmt.Errorf("UniFi rejected API key (HTTP %d): %s", status, localKeyHint)
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("GET %s returned HTTP %d", path, status)
	}
	var payload struct {
		ApplicationVersion string `json:"applicationVersion"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", fmt.Errorf("parse %s response: %w", path, err)
	}
	return payload.ApplicationVersion, nil
}

// ListNetworks returns all networkconf rows (including VPN clients) with numbers preserved.
func (c *Client) ListNetworks(ctx context.Context) ([]map[string]any, error) {
	path := fmt.Sprintf("%s/api/s/%s/rest/networkconf", c.prefix(), url.PathEscape(c.site()))
	raw, status, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	data, err := unwrapEnvelope(http.MethodGet, path, status, raw)
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if err := decodeUseNumber(data, &rows); err != nil {
		return nil, fmt.Errorf("parse networkconf list: %w", err)
	}
	return rows, nil
}

// UpdateNetwork PUTs the full networkconf row back to UniFi, triggering tunnel re-provisioning.
func (c *Client) UpdateNetwork(ctx context.Context, id string, entry map[string]any) (map[string]any, error) {
	if !idPattern.MatchString(id) {
		return nil, fmt.Errorf("invalid UniFi network id %q", id)
	}
	body, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode networkconf row: %w", err)
	}
	path := fmt.Sprintf("%s/api/s/%s/rest/networkconf/%s", c.prefix(), url.PathEscape(c.site()), url.PathEscape(id))
	raw, status, err := c.do(ctx, http.MethodPut, path, body)
	if err != nil {
		return nil, err
	}
	data, err := unwrapEnvelope(http.MethodPut, path, status, raw)
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if err := decodeUseNumber(data, &rows); err == nil {
		if len(rows) > 0 {
			return rows[0], nil
		}
		return nil, nil
	}
	var single map[string]any
	if err := decodeUseNumber(data, &single); err == nil {
		return single, nil
	}
	return nil, nil
}

// CreateNetwork POSTs a new networkconf row to UniFi and validates the returned _id.
func (c *Client) CreateNetwork(ctx context.Context, entry map[string]any) (map[string]any, error) {
	if len(entry) == 0 {
		return nil, errors.New("networkconf payload is required")
	}
	if rawID, ok := entry["_id"]; ok && rawID != nil && strings.TrimSpace(fmt.Sprint(rawID)) != "" {
		return nil, errors.New("networkconf create payload must not include _id")
	}
	body, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode networkconf row: %w", err)
	}
	path := fmt.Sprintf("%s/api/s/%s/rest/networkconf", c.prefix(), url.PathEscape(c.site()))
	raw, status, err := c.do(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}
	data, err := unwrapEnvelope(http.MethodPost, path, status, raw)
	if err != nil {
		return nil, err
	}
	var created map[string]any
	var rows []map[string]any
	if err := decodeUseNumber(data, &rows); err == nil {
		if len(rows) > 0 {
			created = rows[0]
		}
	} else {
		var single map[string]any
		if err := decodeUseNumber(data, &single); err == nil {
			created = single
		}
	}
	if created == nil {
		return nil, errors.New("UniFi create response did not return a networkconf row")
	}
	id := rowString(created, "_id")
	if !idPattern.MatchString(id) {
		return nil, fmt.Errorf("UniFi create response returned missing or invalid _id %q", id)
	}
	return created, nil
}

// VPNConnections polls the v2 endpoint for active VPN client status and optional counters.
func (c *Client) VPNConnections(ctx context.Context) ([]VPNConnection, error) {
	path := fmt.Sprintf("%s/v2/api/site/%s/vpn/connections", c.prefix(), url.PathEscape(c.site()))
	raw, status, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return nil, fmt.Errorf("UniFi refused VPN status request (HTTP %d): %s", status, localKeyHint)
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("GET %s returned HTTP %d", path, status)
	}
	var payload struct {
		Connections []json.RawMessage `json:"connections"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("parse %s response: %w", path, err)
	}
	out := make([]VPNConnection, 0, len(payload.Connections))
	for _, item := range payload.Connections {
		var conn VPNConnection
		if err := json.Unmarshal(item, &conn); err != nil {
			continue
		}
		var rawMap map[string]any
		if err := json.Unmarshal(item, &rawMap); err == nil {
			keys := make([]string, 0, len(rawMap))
			for k := range rawMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			conn.RawKeys = keys
		}
		if conn.NetworkID != "" {
			out = append(out, conn)
		}
	}
	return out, nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("build %s %s request: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	if c.APIKey != "" {
		req.Header.Set("X-API-KEY", c.APIKey)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("UniFi %s %s failed: %w", method, path, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read UniFi %s %s response: %w", method, path, err)
	}
	if len(data) > maxResponseBytes {
		return nil, resp.StatusCode, errors.New("UniFi response exceeded maximum allowed size")
	}
	return data, resp.StatusCode, nil
}

func unwrapEnvelope(method, path string, status int, raw []byte) (json.RawMessage, error) {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return nil, fmt.Errorf("UniFi refused %s %s (HTTP %d): %s", method, path, status, localKeyHint)
	}
	var env struct {
		Meta struct {
			RC  string `json:"rc"`
			Msg string `json:"msg"`
		} `json:"meta"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("UniFi %s %s returned non-JSON (HTTP %d)", method, path, status)
	}
	if status < 200 || status >= 300 || env.Meta.RC != "ok" {
		if env.Meta.Msg != "" {
			return nil, fmt.Errorf("UniFi rejected %s %s (HTTP %d): %s", method, path, status, env.Meta.Msg)
		}
		return nil, fmt.Errorf("UniFi rejected %s %s (HTTP %d, rc=%q)", method, path, status, env.Meta.RC)
	}
	return env.Data, nil
}

func decodeUseNumber(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(target)
}
