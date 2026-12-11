package authz

import (
	"context"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	pkierrors "pqcpki/internal/errors"
)

// Enforce authorizes a protected operation.
//
// With a non-nil gate the approvals must satisfy the policy quorum for action
// over subjectDigest; the returned actor is the "+"-joined approving operator
// IDs and the decision carries the policy hash for the audit trail.
//
// With a nil gate (development deployments without an access policy) the
// caller-asserted fallbackActor is used as before; supplying approvals without
// an installed policy is refused so approvals are never silently ignored.
func Enforce(ctx context.Context, gate Gate, action Action, subjectDigest string, approvals []*Approval, fallbackActor string) (string, *Decision, error) {
	if gate == nil {
		if len(approvals) > 0 {
			return "", nil, pkierrors.Wrap("authorize", pkierrors.ErrAccessDenied, "approvals were supplied but no access policy is installed")
		}
		if strings.TrimSpace(fallbackActor) == "" {
			return "", nil, pkierrors.Wrap("authorize", pkierrors.ErrInvalidInput, fmt.Sprintf("explicit authorization (authorized_by) is required for %s", action))
		}
		return fallbackActor, nil, nil
	}
	decision, err := gate.Authorize(ctx, Request{Action: action, SubjectDigest: subjectDigest, Approvals: approvals})
	if err != nil {
		return "", nil, err
	}
	return decision.AuthorizedBy(), decision, nil
}

// DecisionMeta returns audit metadata for decision (nil-safe).
func DecisionMeta(decision *Decision, subjectDigest string) map[string]string {
	if decision == nil {
		return map[string]string{"access_control": "none (no policy installed)"}
	}
	return map[string]string{
		"access_control": "policy",
		"policy_hash":    decision.PolicyHash,
		"policy_serial":  fmt.Sprintf("%d", decision.PolicySerial),
		"approvers":      strings.Join(decision.Operators, ","),
		"quorum":         fmt.Sprintf("%d", decision.Quorum),
		"subject_digest": subjectDigest,
	}
}

// SubjectDigest binds an approval to the exact parameters of an operation:
// it is DigestFields("action", action, kv...). CA managers and the CLI's
// --print-approval-digest both call the per-operation helpers below so that
// operators can independently recompute what they approve.
func SubjectDigest(action Action, kv ...string) (string, error) {
	return DigestFields(append([]string{"action", string(action)}, kv...)...)
}

// CSRDigest returns the SHA-256 digest of a CSR's DER (PEM armour removed so
// whitespace differences do not change the approval subject).
func CSRDigest(csrPEM []byte) string {
	if block, _ := pem.Decode(csrPEM); block != nil {
		return DigestBytes(block.Bytes)
	}
	return DigestBytes(csrPEM)
}

func durationField(d time.Duration) string {
	if d <= 0 {
		return "default"
	}
	return d.String()
}

func timeField(t time.Time) string {
	if t.IsZero() {
		return "now"
	}
	return t.UTC().Format(time.RFC3339)
}

func listField(v []string) string { return strings.Join(v, ",") }

// RootInitDigest is the approval subject for root.init.
func RootInitDigest(subjectDN, algorithm string, validity time.Duration, maxPathLen int, resume bool) (string, error) {
	return SubjectDigest(ActionRootInit,
		"subject", subjectDN, "algorithm", algorithm, "validity", durationField(validity),
		"max_path_len", fmt.Sprintf("%d", maxPathLen), "resume", fmt.Sprintf("%t", resume))
}

// IssuanceDigest is the approval subject for root.sign-intermediate and
// intermediate.issue-leaf.
func IssuanceDigest(action Action, csrPEM []byte, certID, profile string, validity time.Duration, notBefore time.Time, crlDPs, ocsp, issuerURLs []string) (string, error) {
	return SubjectDigest(action,
		"csr", CSRDigest(csrPEM), "certificate_id", certID, "profile", profile,
		"validity", durationField(validity), "not_before", timeField(notBefore),
		"crl_distribution_points", listField(crlDPs), "ocsp_servers", listField(ocsp), "issuing_certificate_urls", listField(issuerURLs))
}

// RevocationDigest is the approval subject for root.revoke / intermediate.revoke.
func RevocationDigest(action Action, issuerID, serialHex string, reason int) (string, error) {
	return SubjectDigest(action, "issuer", issuerID, "serial", strings.ToLower(serialHex), "reason", fmt.Sprintf("%d", reason))
}

// CRLDigest is the approval subject for root.crl / intermediate.crl.
func CRLDigest(action Action, issuerID string, nextUpdate time.Duration) (string, error) {
	return SubjectDigest(action, "issuer", issuerID, "next_update", durationField(nextUpdate))
}

// KeyDigest is the approval subject for key.generate / key.rotate.
func KeyDigest(action Action, keyID, algorithm, role string) (string, error) {
	return SubjectDigest(action, "key_id", keyID, "algorithm", algorithm, "role", role)
}

// PolicyUpdateDigest is the approval subject for access.policy-update: the
// hash of the proposed policy.
func PolicyUpdateDigest(proposed *Policy) (string, error) {
	if proposed == nil {
		return "", pkierrors.Wrap("policy_update_digest", pkierrors.ErrInvalidInput, "proposed policy is nil")
	}
	return SubjectDigest(ActionPolicyUpdate, "policy_hash", proposed.Hash(), "serial", fmt.Sprintf("%d", proposed.Serial))
}
