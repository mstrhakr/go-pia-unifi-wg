package unifi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// CertInfo describes a console's presented TLS certificate (used by -diagnose).
type CertInfo struct {
	Subject     string
	Issuer      string
	SelfSigned  bool
	IsCA        bool
	DNSNames    []string
	IPAddresses []string
	NotBefore   time.Time
	NotAfter    time.Time
	SHA256      string
	PEM         string
}

// NewTLSConfig returns a fail-closed TLS config for the UniFi console.
//   - certSHA256 pins the exact leaf certificate SHA-256 digest.
//   - certPath accepts either an exact pinned leaf certificate OR a chain issued by a private CA in the file.
//   - If neither is set, the system trust store is used.
func NewTLSConfig(targetHost, certPath, certSHA256 string) (*tls.Config, error) {
	if certSHA256 != "" {
		pinned, err := parseSHA256Fingerprint(certSHA256)
		if err != nil {
			return nil, fmt.Errorf("invalid UniFi certificate fingerprint: %w", err)
		}
		return newCustomVerifyTLSConfig(targetHost, func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("UniFi console presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(sum[:], pinned) != 1 {
				return fmt.Errorf("UniFi certificate SHA-256 mismatch (got %s)", formatFingerprint(sum[:]))
			}
			return nil
		})
	}

	if certPath != "" {
		pemBytes, err := os.ReadFile(certPath)
		if err != nil {
			return nil, fmt.Errorf("read UniFi certificate file %q: %w", certPath, err)
		}
		return NewTLSConfigFromPEM(targetHost, pemBytes)
	}

	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: targetHost,
	}, nil
}

// NewTLSConfigFromPEM builds a fail-closed TLS config from PEM bytes containing either
// a self-signed leaf certificate (matched by exact SHA-256) or a private CA bundle.
func NewTLSConfigFromPEM(targetHost string, pemBytes []byte) (*tls.Config, error) {
	pool := x509.NewCertPool()
	var pinnedDigests [][]byte

	rest := pemBytes
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse UniFi PEM certificate: %w", err)
		}
		pool.AddCert(cert)
		sum := sha256.Sum256(cert.Raw)
		digest := make([]byte, len(sum))
		copy(digest, sum[:])
		pinnedDigests = append(pinnedDigests, digest)
	}

	if len(pinnedDigests) == 0 {
		return nil, errors.New("UniFi certificate PEM contained no CERTIFICATE blocks")
	}

	return newCustomVerifyTLSConfig(targetHost, func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("UniFi console presented no TLS certificate")
		}
		leafSum := sha256.Sum256(rawCerts[0])
		for _, pin := range pinnedDigests {
			if subtle.ConstantTimeCompare(leafSum[:], pin) == 1 {
				return nil
			}
		}

		// Not an exact leaf pin match; try verifying as a chain against the private CA pool.
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("parse UniFi server certificate: %w", err)
		}
		intermediates := x509.NewCertPool()
		for _, raw := range rawCerts[1:] {
			if ic, err := x509.ParseCertificate(raw); err == nil {
				intermediates.AddCert(ic)
			}
		}
		opts := x509.VerifyOptions{
			Roots:         pool,
			Intermediates: intermediates,
			DNSName:       targetHost,
		}
		if _, err := leaf.Verify(opts); err != nil {
			return fmt.Errorf("UniFi certificate did not match pinned cert or CA (got %s): %w", formatFingerprint(leafSum[:]), err)
		}
		return nil
	})
}

func newCustomVerifyTLSConfig(targetHost string, verifyPeer func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error) (*tls.Config, error) {
	if verifyPeer == nil {
		return nil, errors.New("custom TLS verification callback is required")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: targetHost,
		// Standard Go pattern: verification is strictly enforced by verifyPeer.
		InsecureSkipVerify:    true, //nolint:gosec
		VerifyPeerCertificate: verifyPeer,
	}, nil
}

func dialSelfSignedProbe(ctx context.Context, host, port string, timeout time.Duration) (*tls.Conn, error) {
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         host,
			InsecureSkipVerify: true, //nolint:gosec // diagnose-only probe; sends zero HTTP bytes or credentials.
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("TLS probe to %s:%s failed: %w", host, port, err)
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("unexpected non-TLS connection returned by probe dialer")
	}
	return tlsConn, nil
}

// ProbeCertificate performs a diagnostic-only TLS handshake without sending any HTTP request or credentials.
func ProbeCertificate(ctx context.Context, rawURL string, timeout time.Duration) (*CertInfo, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	conn, err := dialSelfSignedProbe(ctx, host, port, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("console completed handshake but presented no certificate")
	}
	cert := state.PeerCertificates[0]
	sum := sha256.Sum256(cert.Raw)
	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	return &CertInfo{
		Subject:     cert.Subject.String(),
		Issuer:      cert.Issuer.String(),
		SelfSigned:  cert.Subject.String() == cert.Issuer.String(),
		IsCA:        cert.IsCA,
		DNSNames:    append([]string(nil), cert.DNSNames...),
		IPAddresses: ips,
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		SHA256:      formatFingerprint(sum[:]),
		PEM:         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
	}, nil
}

func parseSHA256Fingerprint(raw string) ([]byte, error) {
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""), " ", "")
	decoded, err := hex.DecodeString(clean)
	if err != nil || len(decoded) != sha256.Size {
		return nil, errors.New("expected 32-byte SHA-256 hex fingerprint")
	}
	return decoded, nil
}

func formatFingerprint(sum []byte) string {
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}
