// Package web provides an embedded local administration Web GUI and JSON API
// for executing pqc-pki CLI commands and inspecting non-secret PKI state and output.
package web

import (
	"regexp"
	"strings"

	pkierrors "pqcpki/internal/errors"
)

var privateKeyPEMBlockRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

// ScrubPrivateKeys redacts full private key PEM blocks and any leftover private
// key markers before HTTP serialization or in-memory history storage.
func ScrubPrivateKeys(s string) string {
	if s == "" {
		return ""
	}
	if strings.Contains(s, "-----BEGIN ") {
		s = privateKeyPEMBlockRE.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY_MATERIAL]")
		s = pkierrors.RedactSensitive(s)
	}
	return s
}
