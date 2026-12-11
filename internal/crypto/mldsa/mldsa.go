// Package mldsa provides the canonical NIST FIPS 204 ML-DSA cryptographic
// primitives, central algorithm registry, PKCS#8/PKIX PEM serialization,
// signing, verification, and public-key fingerprinting for IntelliDiode PQC-PKI.
package mldsa

import (
	"bytes"
	"crypto"
	stdmldsa "crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	pkierrors "pqcpki/internal/errors"
)

// Algorithm identifies a supported NIST FIPS 204 ML-DSA parameter set.
type Algorithm string

const (
	MLDSA44 Algorithm = "ML-DSA-44"
	MLDSA65 Algorithm = "ML-DSA-65"
	MLDSA87 Algorithm = "ML-DSA-87"

	// DefaultAlgorithm is the default ML-DSA parameter set across the PKI.
	DefaultAlgorithm Algorithm = MLDSA65

	pemTypePrivateKey = "PRIVATE KEY"
	pemTypePublicKey  = "PUBLIC KEY"
)

type algorithmSpec struct {
	algorithm Algorithm
	params    stdmldsa.Parameters
	sigAlg    x509.SignatureAlgorithm
}

var supportedAlgorithms = []algorithmSpec{
	{algorithm: MLDSA44, params: stdmldsa.MLDSA44(), sigAlg: x509.MLDSA44},
	{algorithm: MLDSA65, params: stdmldsa.MLDSA65(), sigAlg: x509.MLDSA65},
	{algorithm: MLDSA87, params: stdmldsa.MLDSA87(), sigAlg: x509.MLDSA87},
}

func lookupByAlgorithm(alg Algorithm) (algorithmSpec, error) {
	for _, spec := range supportedAlgorithms {
		if spec.algorithm == alg {
			return spec, nil
		}
	}
	return algorithmSpec{}, pkierrors.Wrap("lookup_algorithm", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("unsupported algorithm %q", alg))
}

func lookupByParameters(params stdmldsa.Parameters) (algorithmSpec, error) {
	for _, spec := range supportedAlgorithms {
		if spec.params == params {
			return spec, nil
		}
	}
	return algorithmSpec{}, pkierrors.Wrap("lookup_parameters", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("unsupported ML-DSA parameters %q", params.String()))
}

// SupportedAlgorithms returns all supported ML-DSA algorithms in canonical order.
func SupportedAlgorithms() []Algorithm {
	out := make([]Algorithm, len(supportedAlgorithms))
	for i, spec := range supportedAlgorithms {
		out[i] = spec.algorithm
	}
	return out
}

// ParseAlgorithm validates and normalizes an ML-DSA algorithm name.
func ParseAlgorithm(raw string) (Algorithm, error) {
	trimmed := strings.TrimSpace(strings.ToUpper(raw))
	for _, spec := range supportedAlgorithms {
		if string(spec.algorithm) == trimmed {
			return spec.algorithm, nil
		}
	}
	return "", pkierrors.Wrap("parse_algorithm", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("unsupported algorithm %q", raw))
}

// IsValid reports whether alg is a supported ML-DSA parameter set.
func (alg Algorithm) IsValid() bool {
	_, err := lookupByAlgorithm(alg)
	return err == nil
}

// Parameters returns the native crypto/mldsa.Parameters for alg.
func (alg Algorithm) Parameters() (stdmldsa.Parameters, error) {
	spec, err := lookupByAlgorithm(alg)
	if err != nil {
		return stdmldsa.Parameters{}, err
	}
	return spec.params, nil
}

// X509SignatureAlgorithm returns the corresponding crypto/x509.SignatureAlgorithm.
func (alg Algorithm) X509SignatureAlgorithm() (x509.SignatureAlgorithm, error) {
	spec, err := lookupByAlgorithm(alg)
	if err != nil {
		return x509.UnknownSignatureAlgorithm, err
	}
	return spec.sigAlg, nil
}

// AlgorithmFromParameters resolves the canonical Algorithm for native ML-DSA parameters.
func AlgorithmFromParameters(params stdmldsa.Parameters) (Algorithm, error) {
	spec, err := lookupByParameters(params)
	if err != nil {
		return "", err
	}
	return spec.algorithm, nil
}

// AlgorithmFromSignatureAlgorithm resolves the canonical Algorithm from an X.509 signature algorithm.
func AlgorithmFromSignatureAlgorithm(sigAlg x509.SignatureAlgorithm) (Algorithm, error) {
	for _, spec := range supportedAlgorithms {
		if spec.sigAlg == sigAlg {
			return spec.algorithm, nil
		}
	}
	return "", pkierrors.Wrap("algorithm_from_x509", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("unsupported X.509 signature algorithm %v", sigAlg))
}

// AlgorithmFromPublicKey inspects a crypto.PublicKey and returns its ML-DSA Algorithm.
func AlgorithmFromPublicKey(pub crypto.PublicKey) (Algorithm, error) {
	mldsaPub, err := RequirePublicKey(pub)
	if err != nil {
		return "", err
	}
	return AlgorithmFromParameters(mldsaPub.Parameters())
}

// AlgorithmFromPrivateKey inspects a crypto.PrivateKey and returns its ML-DSA Algorithm.
func AlgorithmFromPrivateKey(priv crypto.PrivateKey) (Algorithm, error) {
	mldsaPriv, err := RequirePrivateKey(priv)
	if err != nil {
		return "", err
	}
	return AlgorithmFromPublicKey(mldsaPriv.PublicKey())
}

// AlgorithmFromSigner inspects a crypto.Signer's public key and returns its ML-DSA Algorithm.
func AlgorithmFromSigner(signer crypto.Signer) (Algorithm, error) {
	if signer == nil {
		return "", pkierrors.Wrap("algorithm_from_signer", pkierrors.ErrInvalidInput, "signer must not be nil")
	}
	return AlgorithmFromPublicKey(signer.Public())
}

// RequirePublicKey validates that pub is a non-nil *crypto/mldsa.PublicKey.
func RequirePublicKey(pub crypto.PublicKey) (*stdmldsa.PublicKey, error) {
	if pub == nil {
		return nil, pkierrors.Wrap("require_public_key", pkierrors.ErrInvalidInput, "public key is nil")
	}
	mldsaPub, ok := pub.(*stdmldsa.PublicKey)
	if !ok || mldsaPub == nil {
		return nil, pkierrors.Wrap("require_public_key", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("unexpected public key type %T", pub))
	}
	if _, err := lookupByParameters(mldsaPub.Parameters()); err != nil {
		return nil, err
	}
	return mldsaPub, nil
}

// RequirePrivateKey validates that priv is a non-nil *crypto/mldsa.PrivateKey.
func RequirePrivateKey(priv crypto.PrivateKey) (*stdmldsa.PrivateKey, error) {
	if priv == nil {
		return nil, pkierrors.Wrap("require_private_key", pkierrors.ErrInvalidInput, "private key is nil")
	}
	mldsaPriv, ok := priv.(*stdmldsa.PrivateKey)
	if !ok || mldsaPriv == nil {
		return nil, pkierrors.Wrap("require_private_key", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("unexpected private key type %T", priv))
	}
	if _, err := lookupByParameters(mldsaPriv.PublicKey().Parameters()); err != nil {
		return nil, err
	}
	return mldsaPriv, nil
}

// GeneratedKeyPair holds a newly generated ML-DSA key pair and non-secret metadata fields.
type GeneratedKeyPair struct {
	Algorithm            Algorithm
	PrivateKey           *stdmldsa.PrivateKey
	PublicKey            *stdmldsa.PublicKey
	PublicKeyFingerprint string
}

// GenerateKey generates a new FIPS 204 ML-DSA key pair using crypto/mldsa.GenerateKey.
func GenerateKey(alg Algorithm) (*GeneratedKeyPair, error) {
	params, err := alg.Parameters()
	if err != nil {
		return nil, err
	}
	priv, err := stdmldsa.GenerateKey(params)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "fips") {
			return nil, pkierrors.Wrap("generate_key", errors.Join(pkierrors.ErrFIPSModuleUnavailable, err), "ML-DSA key generation failed")
		}
		return nil, pkierrors.Wrap("generate_key", err, "ML-DSA key generation failed")
	}
	pub := priv.PublicKey()
	fp, err := PublicKeyFingerprintSHA256(pub)
	if err != nil {
		return nil, err
	}
	return &GeneratedKeyPair{
		Algorithm:            alg,
		PrivateKey:           priv,
		PublicKey:            pub,
		PublicKeyFingerprint: fp,
	}, nil
}

// MarshalPrivateKeyPKCS8DER encodes an *mldsa.PrivateKey as PKCS#8 DER.
// Note: PKCS#8 encoding does NOT encrypt private key material.
func MarshalPrivateKeyPKCS8DER(priv crypto.PrivateKey) ([]byte, error) {
	mldsaPriv, err := RequirePrivateKey(priv)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(mldsaPriv)
	if err != nil {
		return nil, pkierrors.Wrap("marshal_pkcs8_der", err, "failed to marshal ML-DSA private key")
	}
	return der, nil
}

// MarshalPrivateKeyPKCS8PEM encodes an *mldsa.PrivateKey as unencrypted PKCS#8 PEM.
// Development-only: PKCS#8 PEM is unencrypted and must be protected via strict file permissions or HSM.
func MarshalPrivateKeyPKCS8PEM(priv crypto.PrivateKey) ([]byte, error) {
	der, err := MarshalPrivateKeyPKCS8DER(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypePrivateKey,
		Bytes: der,
	}), nil
}

// ParsePrivateKeyPKCS8DER parses PKCS#8 DER bytes and verifies the key is *mldsa.PrivateKey.
func ParsePrivateKeyPKCS8DER(der []byte) (*stdmldsa.PrivateKey, error) {
	if len(der) == 0 {
		return nil, pkierrors.Wrap("parse_pkcs8_der", pkierrors.ErrCorruptedKey, "empty PKCS#8 DER input")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, pkierrors.Wrap("parse_pkcs8_der", errors.Join(pkierrors.ErrCorruptedKey, err), "failed to parse PKCS#8 private key")
	}
	mldsaPriv, ok := parsed.(*stdmldsa.PrivateKey)
	if !ok || mldsaPriv == nil {
		return nil, pkierrors.Wrap("parse_pkcs8_der", pkierrors.ErrCorruptedKey, fmt.Sprintf("unexpected private key type %T", parsed))
	}
	if _, err := AlgorithmFromPrivateKey(mldsaPriv); err != nil {
		return nil, pkierrors.Wrap("parse_pkcs8_der", errors.Join(pkierrors.ErrCorruptedKey, err), "unsupported private key parameters")
	}
	return mldsaPriv, nil
}

// ParsePrivateKeyPKCS8PEM decodes a single PKCS#8 PRIVATE KEY PEM block and parses it.
func ParsePrivateKeyPKCS8PEM(pemData []byte) (*stdmldsa.PrivateKey, error) {
	der, err := DecodeSinglePEM(pemData, pemTypePrivateKey)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKeyPKCS8DER(der)
}

// MarshalPublicKeyPKIXDER encodes an *mldsa.PublicKey as SubjectPublicKeyInfo (PKIX) DER.
func MarshalPublicKeyPKIXDER(pub crypto.PublicKey) ([]byte, error) {
	mldsaPub, err := RequirePublicKey(pub)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(mldsaPub)
	if err != nil {
		return nil, pkierrors.Wrap("marshal_pkix_der", err, "failed to marshal ML-DSA public key")
	}
	return der, nil
}

// MarshalPublicKeyPKIXPEM encodes an *mldsa.PublicKey as PKIX PUBLIC KEY PEM.
func MarshalPublicKeyPKIXPEM(pub crypto.PublicKey) ([]byte, error) {
	der, err := MarshalPublicKeyPKIXDER(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypePublicKey,
		Bytes: der,
	}), nil
}

// ParsePublicKeyPKIXDER parses PKIX DER bytes and verifies the key is *mldsa.PublicKey.
func ParsePublicKeyPKIXDER(der []byte) (*stdmldsa.PublicKey, error) {
	if len(der) == 0 {
		return nil, pkierrors.Wrap("parse_pkix_der", pkierrors.ErrCorruptedKey, "empty PKIX DER input")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, pkierrors.Wrap("parse_pkix_der", errors.Join(pkierrors.ErrCorruptedKey, err), "failed to parse PKIX public key")
	}
	mldsaPub, ok := parsed.(*stdmldsa.PublicKey)
	if !ok || mldsaPub == nil {
		return nil, pkierrors.Wrap("parse_pkix_der", pkierrors.ErrCorruptedKey, fmt.Sprintf("unexpected public key type %T", parsed))
	}
	if _, err := AlgorithmFromPublicKey(mldsaPub); err != nil {
		return nil, pkierrors.Wrap("parse_pkix_der", errors.Join(pkierrors.ErrCorruptedKey, err), "unsupported public key parameters")
	}
	return mldsaPub, nil
}

// ParsePublicKeyPKIXPEM decodes a single PKIX PUBLIC KEY PEM block and parses it.
func ParsePublicKeyPKIXPEM(pemData []byte) (*stdmldsa.PublicKey, error) {
	der, err := DecodeSinglePEM(pemData, pemTypePublicKey)
	if err != nil {
		return nil, err
	}
	return ParsePublicKeyPKIXDER(der)
}

// DecodeSinglePEM decodes exactly one PEM block of expectedType and rejects
// trailing garbage or empty payloads.
func DecodeSinglePEM(pemData []byte, expectedType string) ([]byte, error) {
	if len(pemData) == 0 {
		return nil, pkierrors.Wrap("decode_pem", pkierrors.ErrInvalidPEM, "empty PEM input")
	}
	block, rest := pem.Decode(pemData)
	if block == nil {
		return nil, pkierrors.Wrap("decode_pem", pkierrors.ErrInvalidPEM, "no PEM block found")
	}
	if block.Type != expectedType {
		return nil, pkierrors.Wrap("decode_pem", pkierrors.ErrInvalidPEM, fmt.Sprintf("expected PEM block %q, got %q", expectedType, block.Type))
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, pkierrors.Wrap("decode_pem", pkierrors.ErrInvalidPEM, "unexpected trailing data after PEM block")
	}
	if len(block.Bytes) == 0 {
		return nil, pkierrors.Wrap("decode_pem", pkierrors.ErrInvalidPEM, "empty PEM payload")
	}
	return block.Bytes, nil
}

// FingerprintFromPKIXDER computes the lowercase hex SHA-256 digest of PKIX DER bytes.
func FingerprintFromPKIXDER(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// PublicKeyFingerprintSHA256 returns the lowercase hex SHA-256 digest of the
// public key's PKIX SubjectPublicKeyInfo DER encoding.
func PublicKeyFingerprintSHA256(pub crypto.PublicKey) (string, error) {
	der, err := MarshalPublicKeyPKIXDER(pub)
	if err != nil {
		return "", err
	}
	return FingerprintFromPKIXDER(der), nil
}

// VerifyKeyPairMatch confirms that signer's public key and pub are identical ML-DSA keys.
func VerifyKeyPairMatch(signer crypto.Signer, pub crypto.PublicKey) error {
	if signer == nil {
		return pkierrors.Wrap("verify_key_match", pkierrors.ErrInvalidInput, "signer is nil")
	}
	signerPub, err := RequirePublicKey(signer.Public())
	if err != nil {
		return pkierrors.Wrap("verify_key_match", errors.Join(pkierrors.ErrKeyMismatch, err), "invalid signer public key")
	}
	expectedPub, err := RequirePublicKey(pub)
	if err != nil {
		return pkierrors.Wrap("verify_key_match", errors.Join(pkierrors.ErrKeyMismatch, err), "invalid expected public key")
	}
	if !signerPub.Equal(expectedPub) {
		return pkierrors.Wrap("verify_key_match", pkierrors.ErrKeyMismatch, "signer public key does not match expected public key")
	}
	return nil
}

// SignMessage signs the raw message using ML-DSA without pre-hashing.
// It upgrades to crypto.MessageSigner when implemented by signer, and otherwise
// calls crypto.Signer.Sign with a zero hash (crypto.Hash(0)) per Go 1.27 X.509/ML-DSA rules.
func SignMessage(signer crypto.Signer, message []byte, opts *stdmldsa.Options) ([]byte, error) {
	if signer == nil {
		return nil, pkierrors.Wrap("sign_message", pkierrors.ErrInvalidInput, "signer must not be nil")
	}
	if _, err := AlgorithmFromSigner(signer); err != nil {
		return nil, err
	}
	var signerOpts crypto.SignerOpts = crypto.Hash(0)
	if opts != nil && opts.Context != "" {
		signerOpts = opts
	}
	sig, err := crypto.SignMessage(signer, rand.Reader, message, signerOpts)
	if err != nil {
		return nil, pkierrors.Wrap("sign_message", err, "ML-DSA signature generation failed")
	}
	return sig, nil
}

// VerifySignature verifies an ML-DSA signature over raw message using pub.
func VerifySignature(pub crypto.PublicKey, message, signature []byte, opts *stdmldsa.Options) error {
	mldsaPub, err := RequirePublicKey(pub)
	if err != nil {
		return err
	}
	if len(signature) == 0 {
		return pkierrors.Wrap("verify_signature", pkierrors.ErrSignatureInvalid, "empty signature")
	}
	if err := stdmldsa.Verify(mldsaPub, message, signature, opts); err != nil {
		return pkierrors.Wrap("verify_signature", errors.Join(pkierrors.ErrSignatureInvalid, err), "ML-DSA signature verification failed")
	}
	return nil
}
