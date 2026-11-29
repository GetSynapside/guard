package storage

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBuildTLSConfigValidationAndMTLS(t *testing.T) {
	// 1. RequireMTLS without verify-full fails
	if _, err := BuildTLSConfig("db.internal", TLSConfig{RequireMTLS: true, SSLMode: "require"}); err == nil {
		t.Fatal("expected error when RequireMTLS=true and SSLMode != verify-full")
	}

	// 2. RequireMTLS with missing cert paths fails
	if _, err := BuildTLSConfig("db.internal", TLSConfig{RequireMTLS: true, SSLMode: "verify-full"}); err == nil {
		t.Fatal("expected error when RequireMTLS=true and cert paths are empty")
	}

	// 3. Valid mTLS certs succeed
	dir := t.TempDir()
	caPath, certPath, keyPath := writeTestCerts(t, dir)
	tlsCfg, err := BuildTLSConfig("db.internal", TLSConfig{
		SSLMode:        "verify-full",
		RootCertPath:   caPath,
		ClientCertPath: certPath,
		ClientKeyPath:  keyPath,
		RequireMTLS:    true,
	})
	if err != nil {
		t.Fatalf("expected valid mTLS config, got err: %v", err)
	}
	if tlsCfg == nil || tlsCfg.RootCAs == nil || len(tlsCfg.Certificates) != 1 || tlsCfg.ServerName != "db.internal" {
		t.Fatalf("unexpected tlsCfg: %+v", tlsCfg)
	}
}

func writeTestCerts(t *testing.T, dir string) (caPath, certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-cert"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	caPath = filepath.Join(dir, "ca.pem")
	certPath = filepath.Join(dir, "client.pem")
	keyPath = filepath.Join(dir, "client.key")
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return caPath, certPath, keyPath
}
