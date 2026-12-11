package keystore

import (
	"context"
	"crypto"
	"crypto/rand"
	"os"
	"strconv"
	"testing"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	"pqcpki/internal/pkcs11"
)

// BenchmarkHSMSign measures ML-DSA signing latency through the PKCS#11
// provider (C_SignInit+C_Sign plus local verification of every signature).
// Requires the same PQC_PKI_TEST_PKCS11_* environment as TestHSMProviderRealToken.
func BenchmarkHSMSign(b *testing.B) {
	module := os.Getenv("PQC_PKI_TEST_PKCS11_MODULE")
	if module == "" || !pkcs11.Available() {
		b.Skip("PQC_PKI_TEST_PKCS11_MODULE not set or built without cgo")
	}
	slot := -1
	if raw := os.Getenv("PQC_PKI_TEST_PKCS11_SLOT"); raw != "" {
		slot, _ = strconv.Atoi(raw)
	}
	p, err := NewHSMKeyProvider(b.TempDir(), HSMOptions{
		ModulePath: module, TokenLabel: os.Getenv("PQC_PKI_TEST_PKCS11_TOKEN"), SlotID: slot,
		PIN: []byte(os.Getenv("PQC_PKI_TEST_PKCS11_PIN")),
	})
	if err != nil {
		b.Fatal(err)
	}
	defer p.Close()
	ctx := context.Background()
	msg := make([]byte, 1024) // roughly a leaf TBSCertificate
	_, _ = rand.Read(msg)
	for _, alg := range pqcmldsa.SupportedAlgorithms() {
		ref, _, err := p.Generate(ctx, KeyGenerationRequest{KeyID: "bench-" + string(alg) + "-" + strconv.Itoa(os.Getpid()), Algorithm: alg, Role: "bench"})
		if err != nil {
			b.Fatal(err)
		}
		signer, err := p.GetSigner(ctx, ref)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(string(alg), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := crypto.SignMessage(signer, rand.Reader, msg, crypto.Hash(0)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
