package mldsa_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	stdmldsa "crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"strings"
	"testing"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
)

func TestAlgorithmRegistryAndParsing(t *testing.T) {
	algs := pqcmldsa.SupportedAlgorithms()
	if len(algs) != 3 {
		t.Fatalf("expected 3 supported algorithms, got %d", len(algs))
	}

	for _, alg := range algs {
		parsed, err := pqcmldsa.ParseAlgorithm(strings.ToLower(string(alg)))
		if err != nil {
			t.Fatalf("ParseAlgorithm(%q) failed: %v", alg, err)
		}
		if parsed != alg {
			t.Fatalf("expected %q, got %q", alg, parsed)
		}

		params, err := alg.Parameters()
		if err != nil {
			t.Fatalf("Parameters(%q) failed: %v", alg, err)
		}
		roundtrip, err := pqcmldsa.AlgorithmFromParameters(params)
		if err != nil || roundtrip != alg {
			t.Fatalf("AlgorithmFromParameters(%v) = (%q, %v), want %q", params, roundtrip, err, alg)
		}

		x509Alg, err := alg.X509SignatureAlgorithm()
		if err != nil {
			t.Fatalf("X509SignatureAlgorithm(%q) failed: %v", alg, err)
		}
		fromX509, err := pqcmldsa.AlgorithmFromSignatureAlgorithm(x509Alg)
		if err != nil || fromX509 != alg {
			t.Fatalf("AlgorithmFromSignatureAlgorithm(%v) = (%q, %v), want %q", x509Alg, fromX509, err, alg)
		}
	}

	if _, err := pqcmldsa.ParseAlgorithm("RSA-2048"); !errors.Is(err, pkierrors.ErrInvalidAlgorithm) {
		t.Fatalf("expected ErrInvalidAlgorithm for RSA-2048, got %v", err)
	}
}

func TestAllParameterSetsGenerateSerializeSignVerify(t *testing.T) {
	for _, alg := range pqcmldsa.SupportedAlgorithms() {
		t.Run(string(alg), func(t *testing.T) {
			pair, err := pqcmldsa.GenerateKey(alg)
			if err != nil {
				t.Fatalf("GenerateKey(%q) failed: %v", alg, err)
			}

			// Verify fingerprint comes from SPKI DER, never from private key seed.
			spkiDER, err := x509.MarshalPKIXPublicKey(pair.PublicKey)
			if err != nil {
				t.Fatalf("MarshalPKIXPublicKey failed: %v", err)
			}
			expectedFP := sha256.Sum256(spkiDER)
			if pair.PublicKeyFingerprint != hex.EncodeToString(expectedFP[:]) {
				t.Fatalf("fingerprint mismatch: got %s, want %s", pair.PublicKeyFingerprint, hex.EncodeToString(expectedFP[:]))
			}
			seedDigest := sha256.Sum256(pair.PrivateKey.Bytes())
			if pair.PublicKeyFingerprint == hex.EncodeToString(seedDigest[:]) {
				t.Fatalf("fingerprint must never equal hash of private key seed")
			}

			// PKCS#8 private key PEM serialization roundtrip.
			privPEM, err := pqcmldsa.MarshalPrivateKeyPKCS8PEM(pair.PrivateKey)
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPKCS8PEM failed: %v", err)
			}
			if !strings.HasPrefix(string(privPEM), "-----BEGIN PRIVATE KEY-----\n") {
				t.Fatalf("unexpected private PEM header")
			}
			parsedPriv, err := pqcmldsa.ParsePrivateKeyPKCS8PEM(privPEM)
			if err != nil {
				t.Fatalf("ParsePrivateKeyPKCS8PEM failed: %v", err)
			}
			if !parsedPriv.Equal(pair.PrivateKey) {
				t.Fatalf("parsed private key does not match original")
			}
			if !parsedPriv.PublicKey().Equal(pair.PublicKey) {
				t.Fatalf("parsed private key public key does not match original public key")
			}

			// Raw seed must NOT parse as PKCS#8 DER.
			if _, err := pqcmldsa.ParsePrivateKeyPKCS8DER(pair.PrivateKey.Bytes()); err == nil {
				t.Fatalf("raw private key seed unexpectedly parsed as PKCS#8 DER")
			}

			// PKIX public key PEM serialization roundtrip.
			pubPEM, err := pqcmldsa.MarshalPublicKeyPKIXPEM(pair.PublicKey)
			if err != nil {
				t.Fatalf("MarshalPublicKeyPKIXPEM failed: %v", err)
			}
			if !strings.HasPrefix(string(pubPEM), "-----BEGIN PUBLIC KEY-----\n") {
				t.Fatalf("unexpected public PEM header")
			}
			parsedPub, err := pqcmldsa.ParsePublicKeyPKIXPEM(pubPEM)
			if err != nil {
				t.Fatalf("ParsePublicKeyPKIXPEM failed: %v", err)
			}
			if !parsedPub.Equal(pair.PublicKey) {
				t.Fatalf("parsed public key does not match original")
			}
			if err := pqcmldsa.VerifyKeyPairMatch(parsedPriv, parsedPub); err != nil {
				t.Fatalf("VerifyKeyPairMatch failed: %v", err)
			}

			// Sign, verify, modify message, verify failure, restore & sign again.
			msg := []byte("IntelliDiode PQC-PKI ML-DSA signature validation message")
			sig, err := pqcmldsa.SignMessage(pair.PrivateKey, msg, nil)
			if err != nil {
				t.Fatalf("SignMessage failed: %v", err)
			}
			if err := pqcmldsa.VerifySignature(parsedPub, msg, sig, nil); err != nil {
				t.Fatalf("VerifySignature failed: %v", err)
			}

			modified := append([]byte(nil), msg...)
			modified[0] ^= 0x01
			if err := pqcmldsa.VerifySignature(parsedPub, modified, sig, nil); !errors.Is(err, pkierrors.ErrSignatureInvalid) {
				t.Fatalf("expected ErrSignatureInvalid for modified message, got %v", err)
			}

			tamperedSig := append([]byte(nil), sig...)
			tamperedSig[len(tamperedSig)/2] ^= 0xff
			if err := pqcmldsa.VerifySignature(parsedPub, msg, tamperedSig, nil); !errors.Is(err, pkierrors.ErrSignatureInvalid) {
				t.Fatalf("expected ErrSignatureInvalid for tampered signature, got %v", err)
			}

			restoredSig, err := pqcmldsa.SignMessage(parsedPriv, msg, nil)
			if err != nil {
				t.Fatalf("SignMessage with restored key failed: %v", err)
			}
			if err := pqcmldsa.VerifySignature(pair.PublicKey, msg, restoredSig, nil); err != nil {
				t.Fatalf("VerifySignature on restored key signature failed: %v", err)
			}

			// Optional ML-DSA context separation check.
			ctxOpts := &stdmldsa.Options{Context: "key-test-ctx"}
			ctxSig, err := pqcmldsa.SignMessage(parsedPriv, msg, ctxOpts)
			if err != nil {
				t.Fatalf("SignMessage with context failed: %v", err)
			}
			if err := pqcmldsa.VerifySignature(parsedPub, msg, ctxSig, ctxOpts); err != nil {
				t.Fatalf("VerifySignature with context failed: %v", err)
			}
			if err := pqcmldsa.VerifySignature(parsedPub, msg, ctxSig, nil); !errors.Is(err, pkierrors.ErrSignatureInvalid) {
				t.Fatalf("expected ErrSignatureInvalid when context omitted, got %v", err)
			}
		})
	}
}

func TestCorruptedAndNonMLDSAKeysRejected(t *testing.T) {
	// Wrong PEM block type.
	pair, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	pubPEM, err := pqcmldsa.MarshalPublicKeyPKIXPEM(pair.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPublicKeyPKIXPEM failed: %v", err)
	}
	if _, err := pqcmldsa.ParsePrivateKeyPKCS8PEM(pubPEM); !errors.Is(err, pkierrors.ErrInvalidPEM) {
		t.Fatalf("expected ErrInvalidPEM when passing PUBLIC KEY to ParsePrivateKeyPKCS8PEM, got %v", err)
	}

	privPEM, err := pqcmldsa.MarshalPrivateKeyPKCS8PEM(pair.PrivateKey)
	if err != nil {
		t.Fatalf("MarshalPrivateKeyPKCS8PEM failed: %v", err)
	}
	if _, err := pqcmldsa.ParsePublicKeyPKIXPEM(privPEM); !errors.Is(err, pkierrors.ErrInvalidPEM) {
		t.Fatalf("expected ErrInvalidPEM when passing PRIVATE KEY to ParsePublicKeyPKIXPEM, got %v", err)
	}

	// Trailing extra PEM block rejected.
	doublePEM := append(append([]byte(nil), pubPEM...), pubPEM...)
	if _, err := pqcmldsa.ParsePublicKeyPKIXPEM(doublePEM); !errors.Is(err, pkierrors.ErrInvalidPEM) {
		t.Fatalf("expected ErrInvalidPEM for multiple PEM blocks, got %v", err)
	}

	// Corrupted PEM payload.
	corrupted := []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	if _, err := pqcmldsa.ParsePrivateKeyPKCS8PEM(corrupted); !errors.Is(err, pkierrors.ErrCorruptedKey) {
		t.Fatalf("expected ErrCorruptedKey for invalid PKCS#8 payload, got %v", err)
	}

	// Non-ML-DSA ECDSA PKCS#8 private key rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey failed: %v", err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey(ec) failed: %v", err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	if _, err := pqcmldsa.ParsePrivateKeyPKCS8PEM(ecPEM); !errors.Is(err, pkierrors.ErrCorruptedKey) {
		t.Fatalf("expected ErrCorruptedKey for non-ML-DSA ECDSA PKCS#8 key, got %v", err)
	}

	ecPubDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey(ec) failed: %v", err)
	}
	ecPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER})
	if _, err := pqcmldsa.ParsePublicKeyPKIXPEM(ecPubPEM); !errors.Is(err, pkierrors.ErrCorruptedKey) {
		t.Fatalf("expected ErrCorruptedKey for non-ML-DSA ECDSA PKIX key, got %v", err)
	}

	// Key pair mismatch between two independent ML-DSA keys.
	other, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey(other) failed: %v", err)
	}
	if err := pqcmldsa.VerifyKeyPairMatch(pair.PrivateKey, other.PublicKey); !errors.Is(err, pkierrors.ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch, got %v", err)
	}
}

type zeroHashSignerOnly struct {
	inner    *stdmldsa.PrivateKey
	sawSign  bool
	lastMsg  []byte
	lastOpts crypto.SignerOpts
}

func (s *zeroHashSignerOnly) Public() crypto.PublicKey {
	return s.inner.Public()
}

func (s *zeroHashSignerOnly) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("pre-hashed signing rejected for ML-DSA")
	}
	s.sawSign = true
	s.lastMsg = append([]byte(nil), digest...)
	s.lastOpts = opts
	return s.inner.Sign(rand, digest, opts)
}

type messageSignerAdapter struct {
	inner      *stdmldsa.PrivateKey
	sawMsgSign bool
}

func (m *messageSignerAdapter) Public() crypto.PublicKey {
	return m.inner.Public()
}

func (m *messageSignerAdapter) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("Sign should not be called when MessageSigner is implemented")
}

func (m *messageSignerAdapter) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("expected zero-hash SignerOpts for ML-DSA")
	}
	m.sawMsgSign = true
	return m.inner.Sign(rand, msg, opts)
}

func TestMessageSignerAndZeroHashSignerCompatibility(t *testing.T) {
	pair, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	msg := []byte("raw unhashed message for ML-DSA")

	// crypto.MessageSigner preferred path.
	ms := &messageSignerAdapter{inner: pair.PrivateKey}
	sig1, err := pqcmldsa.SignMessage(ms, msg, nil)
	if err != nil {
		t.Fatalf("SignMessage(MessageSigner) failed: %v", err)
	}
	if !ms.sawMsgSign {
		t.Fatalf("expected crypto.MessageSigner.SignMessage to be invoked")
	}
	if err := pqcmldsa.VerifySignature(pair.PublicKey, msg, sig1, nil); err != nil {
		t.Fatalf("VerifySignature failed: %v", err)
	}

	// crypto.Signer-only zero-hash raw-message path.
	zs := &zeroHashSignerOnly{inner: pair.PrivateKey}
	sig2, err := pqcmldsa.SignMessage(zs, msg, nil)
	if err != nil {
		t.Fatalf("SignMessage(Signer-only) failed: %v", err)
	}
	if !zs.sawSign || !bytes.Equal(zs.lastMsg, msg) {
		t.Fatalf("expected zero-hash Signer.Sign to receive raw unhashed message")
	}
	if err := pqcmldsa.VerifySignature(pair.PublicKey, msg, sig2, nil); err != nil {
		t.Fatalf("VerifySignature failed: %v", err)
	}
}
