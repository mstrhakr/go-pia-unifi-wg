package pia

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEmbeddedPIACAFingerprint(t *testing.T) {
	block, _ := pem.Decode(EmbeddedCAPEM())
	if block == nil {
		t.Fatal("failed to decode embedded PIA CA PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	got := strings.Join(parts, ":")
	want := "1F:D2:56:58:45:6E:AB:30:41:FB:A7:7C:CD:39:8A:B8:12:4E:DC:C1:B8:B2:FC:1D:55:FD:F6:B1:BB:FC:9D:70"
	if got != want {
		t.Fatalf("embedded PIA CA SHA-256 = %s, want %s", got, want)
	}
}

func TestGenerateKeyPairAndValidation(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}
	if !IsBase64Key(kp.PrivateKey) || !IsBase64Key(kp.PublicKey) {
		t.Fatalf("generated keys failed IsBase64Key: %+v", kp)
	}
	privBytes, _ := base64.StdEncoding.DecodeString(kp.PrivateKey)
	if privBytes[0]&7 != 0 || privBytes[31]&128 != 0 || privBytes[31]&64 == 0 {
		t.Fatalf("private key not RFC 7748 clamped")
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		t.Fatalf("NewPrivateKey error: %v", err)
	}
	wantPub := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	if kp.PublicKey != wantPub {
		t.Fatalf("public key mismatch: got %s want %s", kp.PublicKey, wantPub)
	}

	if IsBase64Key("not-a-key") || IsBase64Key(kp.PublicKey[:42]+"B=") || IsBase64Key(kp.PublicKey[:43]) {
		t.Fatal("IsBase64Key accepted invalid key")
	}
}

func TestBuildAndParseConfig(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	peer := AddKeyResult{
		PeerIP:     "10.12.34.56",
		ServerKey:  serverKP.PublicKey,
		ServerIP:   "198.51.100.10",
		ServerPort: 1337,
	}
	conf := BuildConfig(kp, peer, "10.0.0.243", "US East")
	parsed := ParseConfig(conf)
	if parsed.Interface["address"] != "10.12.34.56/32" {
		t.Fatalf("address = %q", parsed.Interface["address"])
	}
	if parsed.Interface["privatekey"] != kp.PrivateKey {
		t.Fatal("privatekey mismatch")
	}
	if parsed.Interface["dns"] != "10.0.0.243" {
		t.Fatalf("dns = %q", parsed.Interface["dns"])
	}
	if len(parsed.Peers) != 1 || parsed.Peers[0]["persistentkeepalive"] != "25" {
		t.Fatalf("unexpected peers: %#v", parsed.Peers)
	}
	if len(parsed.UnknownSections) != 0 {
		t.Fatalf("unexpected unknown sections: %#v", parsed.UnknownSections)
	}

	confWithServer := BuildConfigWithServer(kp, peer, "10.0.0.243", "US East", "us-east401.privacy.network")
	if !strings.Contains(confWithServer, "# Server: us-east401.privacy.network\n") {
		t.Fatalf("expected # Server: comment in config:\n%s", confWithServer)
	}
	parsedWithServer := ParseConfig(confWithServer)
	if parsedWithServer.Interface["address"] != "10.12.34.56/32" || len(parsedWithServer.Peers) != 1 {
		t.Fatalf("BuildConfigWithServer produced unparseable config: %#v", parsedWithServer)
	}
	for _, bad := range []string{"", "not a hostname", "bad/host"} {
		if strings.Contains(BuildConfigWithServer(kp, peer, "10.0.0.243", "US East", bad), "# Server:") {
			t.Fatalf("expected # Server: omitted for invalid server CN %q", bad)
		}
	}
}

func TestParseServerList(t *testing.T) {
	raw := []byte(`{"groups":{"wg":[{"name":"wireguard","ports":[1338]}]},"regions":[{"id":"us_east","name":"US East","country":"US","servers":{"wg":[{"ip":"198.51.100.5","cn":"us-east401.privacy.network"},{"ip":"bad-ip","cn":"bad.privacy.network"}]}},{"id":"no_wg","name":"No WG","country":"XX","servers":{}}]}

BASE64SIGNATUREIGNORED==
`)
	list, err := ParseServerList(raw)
	if err != nil {
		t.Fatalf("ParseServerList() error = %v", err)
	}
	if list.WireGuardPort != 1338 {
		t.Fatalf("port = %d, want 1338", list.WireGuardPort)
	}
	if len(list.Regions) != 1 || list.Regions[0].ID != "us_east" || len(list.Regions[0].Servers) != 1 {
		t.Fatalf("unexpected regions: %+v", list.Regions)
	}

	if _, err := ParseServerList([]byte("<!DOCTYPE html><html>portal</html>")); err == nil {
		t.Fatal("expected error for HTML response")
	}
}

func makeTestCAAndLeaf(t *testing.T, dnsName string) (caPEM []byte, serverCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test PIA CA"},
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
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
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
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
	cert, err := tls.X509KeyPair(leafPEM, leafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, cert
}

func TestAddKeyConnectToAndCAPinning(t *testing.T) {
	const cn = "us-east401.privacy.network"
	caPEM, leafCert := makeTestCAAndLeaf(t, cn)
	otherCA, _ := makeTestCAAndLeaf(t, cn)
	serverKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	clientKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/addKey" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("pt") != "tok123" || r.URL.Query().Get("pubkey") != clientKP.PublicKey {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "OK",
			"peer_ip":     "10.20.30.40",
			"server_key":  serverKP.PublicKey,
			"server_ip":   "198.51.100.77",
			"server_port": 1337,
		})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	srv.StartTLS()
	defer srv.Close()

	c := &Client{
		CACertPEM:      caPEM,
		AddKeyDialAddr: srv.Listener.Addr().String(),
		Timeout:        5 * time.Second,
	}
	res, err := c.AddKey(context.Background(), "tok123", clientKP.PublicKey, WireGuardServer{IP: "198.51.100.77", CN: cn}, 1337)
	if err != nil {
		t.Fatalf("AddKey() with pinned CA error = %v", err)
	}
	if res.PeerIP != "10.20.30.40" || res.ServerPort != 1337 {
		t.Fatalf("unexpected AddKeyResult: %+v", res)
	}

	// Wrong CA must fail closed.
	cWrong := &Client{
		CACertPEM:      otherCA,
		AddKeyDialAddr: srv.Listener.Addr().String(),
		Timeout:        5 * time.Second,
	}
	err = nil
	if _, err = cWrong.AddKey(context.Background(), "tok123", clientKP.PublicKey, WireGuardServer{IP: "198.51.100.77", CN: cn}, 1337); err == nil {
		t.Fatal("expected TLS failure with wrong CA")
	} else if strings.Contains(err.Error(), "tok123") {
		t.Fatalf("AddKey error leaked PIA token: %v", err)
	}
}

func TestCryptoPerm(t *testing.T) {
	for _, n := range []int{0, 1, 10} {
		perm := cryptoPerm(n)
		if len(perm) != n {
			t.Fatalf("cryptoPerm(%d) len = %d", n, len(perm))
		}
		seen := make([]bool, n)
		for _, v := range perm {
			if v < 0 || v >= n || seen[v] {
				t.Fatalf("cryptoPerm(%d) invalid permutation: %v", n, perm)
			}
			seen[v] = true
		}
	}
}

func TestProvisionFlow(t *testing.T) {
	const cn = "us-east401.privacy.network"
	caPEM, leafCert := makeTestCAAndLeaf(t, cn)
	serverKP, _ := GenerateKeyPair()

	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/client/v2/token":
			var req map[string]string
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if req["username"] != "p123" || req["password"] != "pw" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-abc"})
		case "/vpninfo/servers/v6":
			fmt.Fprintf(w, "{\"groups\":{\"wg\":[{\"ports\":[1337]}]},\"regions\":[{\"id\":\"us_east\",\"name\":\"US East\",\"country\":\"US\",\"servers\":{\"wg\":[{\"ip\":\"198.51.100.1\",\"cn\":\"%s\"}]}}]}\n\nSIG==\n", cn)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	wgSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "OK",
			"peer_ip":     "10.1.2.3",
			"server_key":  serverKP.PublicKey,
			"server_ip":   "198.51.100.1",
			"server_port": 1337,
		})
	}))
	wgSrv.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	wgSrv.StartTLS()
	defer wgSrv.Close()

	c := &Client{
		TokenURL:       apiSrv.URL + "/api/client/v2/token",
		ServerListURL:  apiSrv.URL + "/vpninfo/servers/v6",
		CACertPEM:      caPEM,
		HTTPClient:     apiSrv.Client(),
		AddKeyDialAddr: wgSrv.Listener.Addr().String(),
		Timeout:        5 * time.Second,
	}
	res, err := c.Provision(context.Background(), "p123", "pw", []string{"missing_region", "us_east"})
	if err != nil {
		t.Fatalf("Provision() error = %v", err)
	}
	if res.Region.ID != "us_east" || res.Peer.PeerIP != "10.1.2.3" {
		t.Fatalf("unexpected ProvisionResult: %+v", res)
	}
}

func TestProvisionFallsBackToSecondRegion(t *testing.T) {
	const cn = "ca-toronto401.privacy.network"
	caPEM, leafCert := makeTestCAAndLeaf(t, cn)
	serverKP, _ := GenerateKeyPair()

	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/client/v2/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-fallback"})
		case "/vpninfo/servers/v6":
			fmt.Fprintf(w, "{\"groups\":{\"wg\":[{\"ports\":[1337]}]},\"regions\":[{\"id\":\"ca_ontario\",\"name\":\"CA Ontario\",\"country\":\"CA\",\"servers\":{\"wg\":[{\"ip\":\"198.51.100.1\",\"cn\":\"ca-ontario401.privacy.network\"}]}},{\"id\":\"ca_toronto\",\"name\":\"CA Toronto\",\"country\":\"CA\",\"servers\":{\"wg\":[{\"ip\":\"198.51.100.2\",\"cn\":\"%s\"}]}}]}\n\nSIG==\n", cn)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	// Single TLS server presenting only CA Toronto's cert; Ontario fails hostname verification.
	wgSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "OK",
			"peer_ip":     "10.2.3.4",
			"server_key":  serverKP.PublicKey,
			"server_ip":   "198.51.100.2",
			"server_port": 1337,
		})
	}))
	wgSrv.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	wgSrv.StartTLS()
	defer wgSrv.Close()

	c := &Client{
		TokenURL:       apiSrv.URL + "/api/client/v2/token",
		ServerListURL:  apiSrv.URL + "/vpninfo/servers/v6",
		CACertPEM:      caPEM,
		HTTPClient:     apiSrv.Client(),
		AddKeyDialAddr: wgSrv.Listener.Addr().String(),
		Timeout:        5 * time.Second,
	}
	res, err := c.Provision(context.Background(), "p123", "pw", []string{"ca_ontario", "ca_toronto"})
	if err != nil {
		t.Fatalf("Provision() fallback error = %v", err)
	}
	if res.Region.ID != "ca_toronto" || res.Server.CN != cn || res.Peer.PeerIP != "10.2.3.4" {
		t.Fatalf("unexpected fallback ProvisionResult: %+v", res)
	}
}
