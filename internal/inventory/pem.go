package inventory

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"time"

	"l9next/internal/stream"
)

type pemMetadata struct {
	CommonName  string    `json:"cn"`
	Domains     []string  `json:"domain"`
	Fingerprint string    `json:"fingerprint_sha256"`
	Issuer      string    `json:"issuer_name"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Serial      string    `json:"serial_number"`
	Key         string    `json:"key_algo"`
	Signature   string    `json:"signature_algo"`
}

// PEMCertificates extracts metadata from a bounded bundle of certificate PEM blocks.
func PEMCertificates(r io.Reader, w io.Writer, opts stream.Options) error {
	limit := opts.Limit
	if limit == 0 {
		limit = 16 << 20
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return err
	}
	if len(data) > limit {
		return fmt.Errorf("PEM input exceeds %d bytes", limit)
	}
	enc := json.NewEncoder(w)
	begin := []byte("-----BEGIN CERTIFICATE-----")
	end := []byte("-----END CERTIFICATE-----")
	for i := 1; ; i++ {
		if opts.Context != nil {
			if err := opts.Context.Err(); err != nil {
				return err
			}
		}
		data = bytes.TrimSpace(data)
		if len(data) == 0 {
			return nil
		}
		if !bytes.HasPrefix(data, begin) {
			return fmt.Errorf("certificate %d: expected a CERTIFICATE block", i)
		}
		index := bytes.Index(data[len(begin):], end)
		if index < 0 {
			return fmt.Errorf("certificate %d: missing PEM end marker", i)
		}
		size := len(begin) + index + len(end)
		raw := data[:size]
		block, rest := pem.Decode(raw)
		data = data[size:]
		var parseErr error
		if block == nil || len(bytes.TrimSpace(rest)) != 0 || bytes.Contains(raw[len(begin):], begin) {
			parseErr = errors.New("invalid certificate PEM")
		}
		var cert *x509.Certificate
		if parseErr == nil {
			cert, parseErr = x509.ParseCertificate(block.Bytes)
		}
		if parseErr != nil {
			parseErr = fmt.Errorf("certificate %d: %w", i, parseErr)
			if opts.OnMalformed == nil {
				return parseErr
			}
			if err := opts.OnMalformed(parseErr); err != nil {
				return err
			}
			continue
		}
		sum := sha256.Sum256(cert.Raw)
		if err := enc.Encode(pemMetadata{
			CommonName: cert.Subject.CommonName, Domains: cert.DNSNames, Fingerprint: hex.EncodeToString(sum[:]),
			Issuer: cert.Issuer.String(), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter,
			Serial: cert.SerialNumber.String(), Key: cert.PublicKeyAlgorithm.String(), Signature: cert.SignatureAlgorithm.String(),
		}); err != nil {
			return err
		}
	}
}
