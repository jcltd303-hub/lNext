package inventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"l9next/internal/stream"
)

func TestPEMMetadata(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	certificate := &x509.Certificate{
		Subject: pkix.Name{CommonName: "fixture.example"}, DNSNames: []string{"fixture.example"},
		SerialNumber: big.NewInt(42), NotBefore: start, NotAfter: start.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(bytes.NewReader(nil), certificate, certificate, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	fixture := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	var stdout bytes.Buffer
	if err := PEMCertificates(bytes.NewReader(fixture), &stdout, stream.Options{}); err != nil {
		t.Fatal(err)
	}
	var got pemMetadata
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(der)
	if got.CommonName != "fixture.example" || len(got.Domains) != 1 || got.Domains[0] != got.CommonName ||
		got.Serial != "42" || got.Key != "Ed25519" || !got.NotBefore.Equal(start) || got.Fingerprint != hex.EncodeToString(hash[:]) {
		t.Fatalf("got %+v", got)
	}
}

func TestPEMRejectsOtherBlocks(t *testing.T) {
	var stdout bytes.Buffer
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic")})
	if err := PEMCertificates(bytes.NewReader(data), &stdout, stream.Options{}); err == nil || stdout.Len() != 0 {
		t.Fatalf("got %q, %v", &stdout, err)
	}
}
