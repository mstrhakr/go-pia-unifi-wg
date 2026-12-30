package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/pia"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/unifi"
)

func TestCheckHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkHealth(u.Host); err != nil {
		t.Fatalf("checkHealth(%q) error = %v", u.Host, err)
	}
}

func TestGenerateInitConf(t *testing.T) {
	conf1, err := generateInitConf("10.0.0.243")
	if err != nil {
		t.Fatalf("generateInitConf() error = %v", err)
	}
	conf2, err := generateInitConf("10.0.0.243")
	if err != nil {
		t.Fatalf("second generateInitConf() error = %v", err)
	}
	if conf1 == conf2 {
		t.Fatal("expected distinct fresh keys on each generateInitConf call")
	}

	row := map[string]any{
		"_id":                                 "init1",
		"name":                                "PIA WireGuard",
		"purpose":                             "vpn-client",
		"vpn_type":                            "wireguard-client",
		"wireguard_client_mode":               "file",
		"wireguard_client_configuration_file": conf1,
		"ip_subnet":                           "10.0.0.2/32",
		"enabled":                             true,
	}
	assessment, err := unifi.AssessRow(row)
	if err != nil {
		t.Fatalf("AssessRow rejected -init-conf output: %v", err)
	}
	if assessment.Mode != "file" || assessment.ExistingDNS != "10.0.0.243" || assessment.CurrentEndpoint != "198.51.100.1:1337" || assessment.CurrentPeerIP != "10.0.0.2" {
		t.Fatalf("unexpected assessment for -init-conf: %+v", assessment)
	}
}

func TestWriteRegionList(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"groups":{"wg":[{"ports":[1337]}]},"regions":[{"id":"us_east","name":"US East","country":"US","port_forward":false,"geo":false,"servers":{"wg":[{"ip":"198.51.100.1","cn":"us-east.privacy.network"}]}},{"id":"ca_toronto","name":"CA Toronto","country":"CA","port_forward":true,"geo":false,"servers":{"wg":[{"ip":"198.51.100.2","cn":"ca-tor1.privacy.network"},{"ip":"198.51.100.3","cn":"ca-tor2.privacy.network"}]}}]}

SIG==
`))
	}))
	defer srv.Close()

	client := &pia.Client{
		ServerListURL: srv.URL,
		HTTPClient:    srv.Client(),
	}
	var buf bytes.Buffer
	if err := writeRegionList(context.Background(), &buf, client); err != nil {
		t.Fatalf("writeRegionList() error = %v", err)
	}
	out := buf.String()
	idxCA := strings.Index(out, "ca_toronto")
	idxUS := strings.Index(out, "us_east")
	if !strings.Contains(out, "ID") || idxCA < 0 || idxUS < 0 || idxCA > idxUS {
		t.Fatalf("expected sorted table with ca_toronto before us_east:\n%s", out)
	}
	if !strings.Contains(out, "CA Toronto") || !strings.Contains(out, "2") || !strings.Contains(out, "true") {
		t.Fatalf("missing region metadata in output:\n%s", out)
	}
}

func TestUnraidTemplateValidXML(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "unraid", "my-go-pia-unifi-wg.xml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read Unraid template: %v", err)
	}
	var root struct {
		XMLName    xml.Name `xml:"Container"`
		Repository string   `xml:"Repository"`
		Configs    []struct {
			Target string `xml:"Target,attr"`
		} `xml:"Config"`
	}
	if err := xml.Unmarshal(data, &root); err != nil {
		t.Fatalf("invalid Unraid template XML: %v", err)
	}
	if root.Repository != "ghcr.io/mstrhakr/go-pia-unifi-wg:latest" {
		t.Fatalf("unexpected template Repository: %q", root.Repository)
	}
	if len(root.Configs) == 0 {
		t.Fatal("expected Config entries in Unraid template")
	}
}
