package unifi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/pia"
)

func makeSelfSignedLeaf(t *testing.T, dnsName string) (cert tls.Certificate, certPEM []byte, fp string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return cert, certPEM, formatFingerprint(sum[:])
}

func makePrivateCAAndIPCert(t *testing.T) (caPEM []byte, leafCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Private UniFi CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, _ := x509.MarshalECPrivateKey(leafKey)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	leafCert, err = tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, leafCert
}

func TestTLSPinningLeafAndCA(t *testing.T) {
	leafCert, leafPEM, leafFP := makeSelfSignedLeaf(t, "unifi.local")
	_, wrongPEM, wrongFP := makeSelfSignedLeaf(t, "unifi.local")

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "secret-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"applicationVersion": "10.0.162"})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	srv.StartTLS()
	defer srv.Close()

	// ProbeCertificate should read exact fingerprint without sending credentials.
	info, err := ProbeCertificate(context.Background(), srv.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("ProbeCertificate() error = %v", err)
	}
	if info.SHA256 != leafFP || !info.SelfSigned || info.IsCA {
		t.Fatalf("unexpected CertInfo: %+v", info)
	}

	// Pin by SHA-256 fingerprint.
	cFP, err := NewClient(Options{BaseURL: srv.URL, APIKey: "secret-key", CertSHA256: leafFP})
	if err != nil {
		t.Fatal(err)
	}
	ver, err := cFP.Info(context.Background())
	if err != nil || ver != "10.0.162" {
		t.Fatalf("Info() with pinned fingerprint: ver=%q err=%v", ver, err)
	}

	// Wrong fingerprint must fail.
	cBadFP, _ := NewClient(Options{BaseURL: srv.URL, APIKey: "secret-key", CertSHA256: wrongFP})
	if _, err := cBadFP.Info(context.Background()); err == nil {
		t.Fatal("expected TLS failure with wrong fingerprint")
	}

	// Pin by leaf PEM file (works even though SAN is unifi.local and URL is 127.0.0.1).
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "good.pem")
	badPath := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(goodPath, leafPEM, 0o600)
	_ = os.WriteFile(badPath, wrongPEM, 0o600)

	cPEM, err := NewClient(Options{BaseURL: srv.URL, APIKey: "secret-key", CertPath: goodPath})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cPEM.Info(context.Background()); err != nil {
		t.Fatalf("Info() with pinned leaf PEM failed: %v", err)
	}
	cBadPEM, _ := NewClient(Options{BaseURL: srv.URL, APIKey: "secret-key", CertPath: badPath})
	if _, err := cBadPEM.Info(context.Background()); err == nil {
		t.Fatal("expected TLS failure with wrong PEM")
	}

	// Private CA chain verification.
	caPEM, caLeaf := makePrivateCAAndIPCert(t)
	caSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"applicationVersion": "10.1.0"})
	}))
	caSrv.TLS = &tls.Config{Certificates: []tls.Certificate{caLeaf}}
	caSrv.StartTLS()
	defer caSrv.Close()

	caPath := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(caPath, caPEM, 0o600)
	cCA, err := NewClient(Options{BaseURL: caSrv.URL, APIKey: "k", CertPath: caPath})
	if err != nil {
		t.Fatal(err)
	}
	if ver, err := cCA.Info(context.Background()); err != nil || ver != "10.1.0" {
		t.Fatalf("Info() with private CA: ver=%q err=%v", ver, err)
	}
}

func TestCustomVerifyTLSConfigRequiresCallback(t *testing.T) {
	if _, err := newCustomVerifyTLSConfig("example.com", nil); err == nil {
		t.Fatal("expected error when custom TLS verify callback is nil")
	}
}

func TestClientEndpointsAndMetaRC(t *testing.T) {
	var putBody map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxy/network/integration/v1/info":
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case r.Method == http.MethodGet && r.URL.Path == "/proxy/network/api/s/default/rest/networkconf":
			_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"abc123","name":"PIA","purpose":"vpn-client","vpn_type":"wireguard-client","large_id":9007199254740993}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/proxy/network/api/s/default/rest/networkconf/abc123":
			_ = decodeUseNumber(readAll(t, r), &putBody)
			_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"abc123","ip_subnet":"10.2.3.4/32"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/proxy/network/v2/api/site/default/vpn/connections":
			_, _ = w.Write([]byte(`{"connections":[{"network_id":"abc123","status":"CONNECTING","type":"WIREGUARD_CLIENT","notes":["CONNECTING_LONGER_THAN_USUAL"],"rx_bytes":1234,"tx_bytes":5678}]}`))
		default:
			_, _ = w.Write([]byte(`{"meta":{"rc":"error","msg":"api.err.Unknown"}}`))
		}
	}))
	defer srv.Close()

	c := &Client{
		BaseURL:    srv.URL,
		APIKey:     "bad",
		Site:       "default",
		HTTPClient: srv.Client(),
	}

	// 401 includes local key hint.
	_, err := c.Info(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Control Plane") {
		t.Fatalf("expected Site Manager hint on 401, got %v", err)
	}

	// ListNetworks preserves large integer via json.Number.
	nets, err := c.ListNetworks(context.Background())
	if err != nil || len(nets) != 1 {
		t.Fatalf("ListNetworks() len=%d err=%v", len(nets), err)
	}
	num, ok := nets[0]["large_id"].(json.Number)
	if !ok || num.String() != "9007199254740993" {
		t.Fatalf("large_id not preserved: %#v", nets[0]["large_id"])
	}

	// UpdateNetwork succeeds and echoes stored row.
	stored, err := c.UpdateNetwork(context.Background(), "abc123", nets[0])
	if err != nil || stored["ip_subnet"] != "10.2.3.4/32" {
		t.Fatalf("UpdateNetwork() stored=%#v err=%v", stored, err)
	}

	// VPNConnections parses status, notes, and optional rx_bytes/tx_bytes.
	conns, err := c.VPNConnections(context.Background())
	if err != nil || len(conns) != 1 {
		t.Fatalf("VPNConnections() len=%d err=%v", len(conns), err)
	}
	if conns[0].Status != "CONNECTING" || conns[0].RxBytes == nil || *conns[0].RxBytes != 1234 {
		t.Fatalf("unexpected connection: %+v", conns[0])
	}
}

func TestUpdateNetworkUUIDAndInvalidID(t *testing.T) {
	const uuidID = "8f29c610-e700-45f4-a907-170ca53f59ec"
	var gotPath string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"` + uuidID + `","ip_subnet":"10.2.3.4/32"}]}`))
	}))
	defer srv.Close()

	c := &Client{
		BaseURL:    srv.URL,
		APIKey:     "key",
		Site:       "default",
		HTTPClient: srv.Client(),
	}

	stored, err := c.UpdateNetwork(context.Background(), uuidID, map[string]any{"_id": uuidID})
	if err != nil {
		t.Fatalf("UpdateNetwork(uuid) error = %v", err)
	}
	wantPath := "/proxy/network/api/s/default/rest/networkconf/" + uuidID
	if gotPath != wantPath {
		t.Fatalf("UpdateNetwork(uuid) path = %q, want %q", gotPath, wantPath)
	}
	if stored["_id"] != uuidID {
		t.Fatalf("UpdateNetwork(uuid) stored = %#v", stored)
	}

	for _, badID := range []string{"", "../bad", "foo/bar", "-leading-hyphen", "_leading_underscore", "has.dot", "has space", "a?b=c"} {
		if _, err := c.UpdateNetwork(context.Background(), badID, map[string]any{}); err == nil {
			t.Fatalf("expected error for invalid network id %q", badID)
		}
	}
}

func readAll(t *testing.T, r *http.Request) []byte {
	t.Helper()
	var raw json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		return nil
	}
	return raw
}

func TestPatchRowFileAndManualModes(t *testing.T) {
	oldKeys, _ := pia.GenerateKeyPair()
	newKeys, _ := pia.GenerateKeyPair()
	serverKeys, _ := pia.GenerateKeyPair()
	peer := pia.AddKeyResult{
		PeerIP:     "10.50.60.70",
		ServerKey:  serverKeys.PublicKey,
		ServerIP:   "198.51.100.9",
		ServerPort: 1337,
	}
	oldConf := pia.BuildConfig(oldKeys, peer, "1.1.1.1", "Old")

	// File mode preserves existing DNS and unrelated fields.
	fileRow := map[string]any{
		"_id":                                 "id1",
		"name":                                "PIA File",
		"purpose":                             "vpn-client",
		"vpn_type":                            "wireguard-client",
		"wireguard_client_mode":               "file",
		"wireguard_client_configuration_file": oldConf,
		"ip_subnet":                           "10.0.0.2/32",
		"custom_field":                        "keep-me",
	}
	assessment, err := AssessRow(fileRow)
	if err != nil {
		t.Fatalf("AssessRow(file) error = %v", err)
	}
	if assessment.Mode != "file" || assessment.ExistingDNS != "1.1.1.1" {
		t.Fatalf("unexpected assessment: %+v", assessment)
	}
	newConf := pia.BuildConfig(newKeys, peer, assessment.ExistingDNS, "US East")
	patched, changes, err := PatchRow(fileRow, newKeys, peer, newConf, "us_east")
	if err != nil {
		t.Fatalf("PatchRow(file) error = %v", err)
	}
	if patched["custom_field"] != "keep-me" || patched["ip_subnet"] != "10.50.60.70/32" {
		t.Fatalf("unexpected patched file row: %+v", patched)
	}
	joinedChanges := strings.Join(changes, "\n")
	if strings.Contains(joinedChanges, newKeys.PrivateKey) {
		t.Fatal("private key leaked into changes summary")
	}
	if !strings.Contains(joinedChanges, "wireguard_client_configuration_file (redacted)") {
		t.Fatalf("missing redacted file config entry in changes: %v", changes)
	}

	// Echo mismatch detection.
	if err := VerifyEcho(patched, map[string]any{"ip_subnet": "10.99.99.99/32"}); err == nil {
		t.Fatal("expected echo mismatch error")
	}

	// Manual mode updates keys & peer fields and rejects masked PSK.
	manualRow := map[string]any{
		"_id":                              "id2",
		"name":                             "PIA Manual",
		"purpose":                          "vpn-client",
		"vpn_type":                         "wireguard-client",
		"wireguard_client_mode":            "manual",
		"x_wireguard_private_key":          oldKeys.PrivateKey,
		"wireguard_public_key":             oldKeys.PublicKey,
		"wireguard_client_peer_public_key": serverKeys.PublicKey,
		"wireguard_client_peer_ip":         "198.51.100.1",
		"wireguard_client_peer_port":       json.Number("1337"),
		"ip_subnet":                        "10.0.0.2/32",
	}
	patchedManual, manualChanges, err := PatchRow(manualRow, newKeys, peer, newConf, "us_east")
	if err != nil {
		t.Fatalf("PatchRow(manual) error = %v", err)
	}
	if patchedManual["x_wireguard_private_key"] != newKeys.PrivateKey || patchedManual["wireguard_public_key"] != newKeys.PublicKey {
		t.Fatal("manual keys not updated")
	}
	joinedManualChanges := strings.Join(manualChanges, "\n")
	if strings.Contains(joinedManualChanges, newKeys.PrivateKey) {
		t.Fatal("private key leaked into manual changes summary")
	}
	if !strings.Contains(joinedManualChanges, "x_wireguard_private_key (redacted)") {
		t.Fatalf("missing redacted private key entry in manual changes: %v", manualChanges)
	}

	manualRow["wireguard_client_preshared_key_enabled"] = true
	manualRow["wireguard_client_preshared_key"] = "********"
	if _, err := AssessRow(manualRow); err == nil {
		t.Fatal("expected refusal for masked preshared key")
	}
}

func TestAssessRowHydratesMetadata(t *testing.T) {
	keys, _ := pia.GenerateKeyPair()
	srvKeys, _ := pia.GenerateKeyPair()
	peer := pia.AddKeyResult{
		PeerIP:     "10.50.60.70",
		ServerKey:  srvKeys.PublicKey,
		ServerIP:   "198.51.100.9",
		ServerPort: 1337,
	}

	// File mode with # Server: comment.
	confFull := pia.BuildConfigWithServer(keys, peer, "10.0.0.243", "CA Toronto", "ca-toronto401.privacy.network")
	fileRow := map[string]any{
		"_id":                                 "id-full",
		"name":                                "PIA File",
		"purpose":                             "vpn-client",
		"vpn_type":                            "wireguard-client",
		"wireguard_client_mode":               "file",
		"wireguard_client_configuration_file": confFull,
		"ip_subnet":                           "10.99.99.99/32",
		"enabled":                             true,
	}
	aFull, err := AssessRow(fileRow)
	if err != nil {
		t.Fatalf("AssessRow(file full) error = %v", err)
	}
	if aFull.CurrentRegion != "CA Toronto" || aFull.CurrentServerCN != "ca-toronto401.privacy.network" || aFull.CurrentEndpoint != "198.51.100.9:1337" || aFull.CurrentPeerIP != "10.50.60.70" {
		t.Fatalf("unexpected hydrated file assessment: %+v", aFull)
	}

	// File mode without # Server:, with ip_subnet fallback and malformed server/endpoint ignored.
	confLegacy := "# Private Internet Access - US East\n# Server: invalid host!\n[Interface]\nPrivateKey = " + keys.PrivateKey + "\n[Peer]\nPublicKey = " + srvKeys.PublicKey + "\nEndpoint = not-an-endpoint\n"
	legacyRow := map[string]any{
		"_id":                                 "id-legacy",
		"name":                                "PIA Legacy",
		"purpose":                             "vpn-client",
		"vpn_type":                            "wireguard-client",
		"wireguard_client_mode":               "file",
		"wireguard_client_configuration_file": confLegacy,
		"ip_subnet":                           "10.22.33.44/32",
		"enabled":                             true,
	}
	aLegacy, err := AssessRow(legacyRow)
	if err != nil {
		t.Fatalf("AssessRow(file legacy) error = %v", err)
	}
	if aLegacy.CurrentRegion != "US East" || aLegacy.CurrentServerCN != "" || aLegacy.CurrentEndpoint != "" || aLegacy.CurrentPeerIP != "10.22.33.44" {
		t.Fatalf("unexpected hydrated legacy assessment: %+v", aLegacy)
	}

	// Manual mode with json.Number and float64 ports.
	for _, portVal := range []any{json.Number("1338"), float64(1338)} {
		manualRow := map[string]any{
			"_id":                              "id-manual",
			"name":                             "PIA Manual",
			"purpose":                          "vpn-client",
			"vpn_type":                         "wireguard-client",
			"wireguard_client_mode":            "manual",
			"x_wireguard_private_key":          keys.PrivateKey,
			"wireguard_client_peer_public_key": srvKeys.PublicKey,
			"wireguard_client_peer_ip":         "203.0.113.5",
			"wireguard_client_peer_port":       portVal,
			"ip_subnet":                        "10.77.88.99/32",
		}
		aManual, err := AssessRow(manualRow)
		if err != nil {
			t.Fatalf("AssessRow(manual %T) error = %v", portVal, err)
		}
		if aManual.CurrentEndpoint != "203.0.113.5:1338" || aManual.CurrentPeerIP != "10.77.88.99" {
			t.Fatalf("unexpected manual assessment (%T): %+v", portVal, aManual)
		}
	}
}
