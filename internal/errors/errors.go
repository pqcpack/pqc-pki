// Package pkierrors defines canonical sentinel errors and error helpers shared
// across IntelliDiode PQC-PKI modules.
package pkierrors

import (
	"errors"
	"fmt"
	"strings"
)

// Sentinel errors used across key management, storage, and cryptographic layers.
var (
	ErrInvalidInput             = errors.New("invalid input")
	ErrInvalidAlgorithm         = errors.New("unsupported or invalid ML-DSA algorithm")
	ErrInvalidKeyID             = errors.New("invalid key identifier")
	ErrKeyNotFound              = errors.New("key not found")
	ErrKeyAlreadyExists         = errors.New("key already exists")
	ErrKeyNotActive             = errors.New("key is not active")
	ErrKeyMismatch              = errors.New("private and public key do not match")
	ErrInvalidPEM               = errors.New("invalid PEM encoding or unexpected block type")
	ErrCorruptedKey             = errors.New("corrupted or unparseable key material")
	ErrSignatureInvalid         = errors.New("digital signature verification failed")
	ErrPathTraversal            = errors.New("path traversal or unsafe path rejected")
	ErrInsecurePermissions      = errors.New("insecure file or directory permissions")
	ErrHSMUnavailable           = errors.New("HSM backend unavailable (fail-closed)")
	ErrUnsupportedOperation     = errors.New("operation not supported by backend")
	ErrFIPSModuleUnavailable    = errors.New("ML-DSA unavailable under active FIPS cryptographic module")
	ErrCertificateNotFound      = errors.New("certificate not found")
	ErrCertificateAlreadyExists = errors.New("certificate already exists")
	ErrInvalidCertificate       = errors.New("invalid X.509 certificate")
	ErrInvalidProfile           = errors.New("invalid certificate profile")
	ErrCertificateExpired       = errors.New("certificate expired")
	ErrCertificateNotYetValid   = errors.New("certificate not yet valid")
	ErrPolicyViolation          = errors.New("certificate policy violation")
	ErrSerialCollision          = errors.New("serial number allocation collision")
	ErrInvalidSerial            = errors.New("invalid certificate serial number")
	ErrUntrustedRoot            = errors.New("root certificate is not installed in an explicit trust store")
	ErrCSRNotFound              = errors.New("certificate signing request not found")
	ErrInvalidCSR               = errors.New("invalid certificate signing request")
	ErrUnauthorizedExtension    = errors.New("unauthorized CSR extension requested")
	ErrUnauthorizedIdentity     = errors.New("identity rejected by enrollment authorization policy")
	ErrAccessDenied             = errors.New("access denied by CA access-control policy")
	ErrCertificateRevoked       = errors.New("certificate revoked")
	ErrAlreadyRevoked           = errors.New("certificate already revoked")
	ErrRevocationUnavailable    = errors.New("revocation status unavailable or stale")
)

// OpError annotates an error with the failing operation while preserving the
// underlying sentinel chain for errors.Is / errors.As.
type OpError struct {
	Op     string
	Detail string
	Err    error
}

// Error returns a sanitized human-readable error message.
func (e *OpError) Error() string {
	if e == nil {
		return ""
	}
	var msg string
	switch {
	case e.Op != "" && e.Detail != "" && e.Err != nil:
		msg = fmt.Sprintf("%s: %s: %v", e.Op, RedactSensitive(e.Detail), e.Err)
	case e.Op != "" && e.Err != nil:
		msg = fmt.Sprintf("%s: %v", e.Op, e.Err)
	case e.Op != "" && e.Detail != "":
		msg = fmt.Sprintf("%s: %s", e.Op, RedactSensitive(e.Detail))
	case e.Err != nil:
		msg = e.Err.Error()
	default:
		msg = e.Detail
	}
	return RedactSensitive(msg)
}

// Unwrap exposes the underlying error for errors.Is and errors.As.
func (e *OpError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Wrap constructs an OpError for an operation and underlying error.
func Wrap(op string, err error, detail string) error {
	if err == nil {
		return nil
	}
	return &OpError{
		Op:     op,
		Detail: detail,
		Err:    err,
	}
}

// RedactSensitive strips any accidental PEM private key blocks or sensitive
// markers before an error or log message is emitted.
func RedactSensitive(msg string) string {
	if msg == "" || !strings.Contains(msg, "-----BEGIN ") {
		return msg
	}
	markers := []string{
		"-----BEGIN PRIVATE KEY-----",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----",
	}
	for _, marker := range markers {
		if strings.Contains(msg, marker) {
			return "[REDACTED_PRIVATE_KEY_MATERIAL]"
		}
	}
	return msg
}
