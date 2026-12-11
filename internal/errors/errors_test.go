package pkierrors_test

import (
	"errors"
	"strings"
	"testing"

	pkierrors "pqcpki/internal/errors"
)

func TestOpErrorWrapAndRedact(t *testing.T) {
	wrapped := pkierrors.Wrap("load_key", pkierrors.ErrCorruptedKey, "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----")
	if !errors.Is(wrapped, pkierrors.ErrCorruptedKey) {
		t.Fatalf("expected errors.Is to match ErrCorruptedKey")
	}
	msg := wrapped.Error()
	if strings.Contains(msg, "SECRET") || strings.Contains(msg, "BEGIN PRIVATE KEY") {
		t.Fatalf("expected private key marker to be redacted, got %q", msg)
	}
	if !strings.Contains(msg, "[REDACTED_PRIVATE_KEY_MATERIAL]") {
		t.Fatalf("expected redaction marker, got %q", msg)
	}

	wrappedUnderlying := pkierrors.Wrap("parse_key", errors.New("-----BEGIN PRIVATE KEY-----\nLEAKED_ERR\n-----END PRIVATE KEY-----"), "failed")
	if strings.Contains(wrappedUnderlying.Error(), "LEAKED_ERR") || !strings.Contains(wrappedUnderlying.Error(), "[REDACTED_PRIVATE_KEY_MATERIAL]") {
		t.Fatalf("expected underlying error PEM marker to be redacted, got %q", wrappedUnderlying.Error())
	}
}
