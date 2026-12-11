package authz

import (
	"context"
	"crypto"
	stdmldsa "crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
)

// approvalContext is the FIPS 204 context string that domain-separates
// approval signatures from every other ML-DSA signature in the system.
const approvalContext = "pqcpki-approval-v1"

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	noncePattern  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Approval is one operator's signed consent to perform Action on the object
// identified by SubjectDigest within [IssuedAt, ExpiresAt].
type Approval struct {
	Version       int       `json:"version"`
	Operator      string    `json:"operator"`
	Action        Action    `json:"action"`
	SubjectDigest string    `json:"subject_digest"`
	Nonce         string    `json:"nonce"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Signature     string    `json:"signature"`
}

// signingPayload is the exact byte string the operator signs. Every field is
// validated to exclude newlines, so the line encoding is unambiguous.
func (a *Approval) signingPayload() []byte {
	return []byte(fmt.Sprintf("version=%d\noperator=%s\naction=%s\nsubject_digest=%s\nnonce=%s\nissued_at=%s\nexpires_at=%s\n",
		a.Version, a.Operator, a.Action, a.SubjectDigest, a.Nonce,
		a.IssuedAt.UTC().Format(time.RFC3339), a.ExpiresAt.UTC().Format(time.RFC3339)))
}

func (a *Approval) validateShape() error {
	fail := func(msg string) error { return pkierrors.Wrap("approval", pkierrors.ErrInvalidInput, msg) }
	if a.Version != 1 {
		return fail("unsupported approval version")
	}
	if a.Operator == "" || strings.ContainsAny(a.Operator, "\n\r=") {
		return fail("invalid operator id")
	}
	if _, err := ParseAction(string(a.Action)); err != nil {
		return err
	}
	if !digestPattern.MatchString(a.SubjectDigest) {
		return fail("subject_digest must be sha256:<64 lowercase hex>")
	}
	if !noncePattern.MatchString(a.Nonce) {
		return fail("nonce must be 32 lowercase hex characters")
	}
	if a.IssuedAt.IsZero() || !a.ExpiresAt.After(a.IssuedAt) {
		return fail("approval validity window is invalid")
	}
	return nil
}

// SignApproval creates an approval signed by signer (an operator key).
func SignApproval(operatorID string, action Action, subjectDigest string, ttl time.Duration, signer crypto.Signer, now time.Time) (*Approval, error) {
	if ttl <= 0 || ttl > MaxApprovalTTLLimit {
		return nil, pkierrors.Wrap("sign_approval", pkierrors.ErrInvalidInput, "approval ttl must be positive and at most 168h")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	issued := now.UTC().Truncate(time.Second)
	a := &Approval{
		Version:       1,
		Operator:      operatorID,
		Action:        action,
		SubjectDigest: subjectDigest,
		Nonce:         hex.EncodeToString(nonce[:]),
		IssuedAt:      issued,
		ExpiresAt:     issued.Add(ttl),
	}
	if err := a.validateShape(); err != nil {
		return nil, err
	}
	sig, err := pqcmldsa.SignMessage(signer, a.signingPayload(), &stdmldsa.Options{Context: approvalContext})
	if err != nil {
		return nil, err
	}
	a.Signature = base64.StdEncoding.EncodeToString(sig)
	return a, nil
}

// ParseApproval decodes an approval JSON document.
func ParseApproval(data []byte) (*Approval, error) {
	var a Approval
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, pkierrors.Wrap("parse_approval", pkierrors.ErrInvalidInput, fmt.Sprintf("invalid approval JSON: %v", err))
	}
	if err := a.validateShape(); err != nil {
		return nil, err
	}
	return &a, nil
}

// Request asks the Authorizer to permit Action on SubjectDigest.
type Request struct {
	Action        Action
	SubjectDigest string
	Approvals     []*Approval
}

// Decision records who authorized an action under which policy revision.
type Decision struct {
	Action       Action   `json:"action"`
	Operators    []string `json:"operators"`
	Quorum       int      `json:"quorum"`
	PolicyHash   string   `json:"policy_hash"`
	PolicySerial int      `json:"policy_serial"`
}

// AuthorizedBy renders the approving operators for audit records, e.g. "alice+bob".
func (d *Decision) AuthorizedBy() string {
	if d == nil {
		return ""
	}
	return strings.Join(d.Operators, "+")
}

// Gate authorizes protected actions. CA managers enforce a non-nil Gate.
type Gate interface {
	Authorize(ctx context.Context, req Request) (*Decision, error)
}

// NonceStore records consumed approval nonces to prevent replay.
type NonceStore interface {
	// Consume atomically records all nonces; it fails with ErrReplay if any was used before.
	Consume(ctx context.Context, entries []UsedNonce) error
}

// UsedNonce is a consumed approval nonce.
type UsedNonce struct {
	Nonce     string    `json:"nonce"`
	Operator  string    `json:"operator"`
	Action    Action    `json:"action"`
	ExpiresAt time.Time `json:"expires_at"`
	UsedAt    time.Time `json:"used_at"`
}

// ErrReplay reports reuse of an approval nonce.
var ErrReplay = errors.New("approval replay detected (nonce already consumed)")

// Authorizer verifies approvals against a Policy.
type Authorizer struct {
	policy  *Policy
	nonces  NonceStore
	now     func() time.Time
	maxSkew time.Duration
}

// NewAuthorizer builds an Authorizer; nonces must not be nil.
func NewAuthorizer(policy *Policy, nonces NonceStore) (*Authorizer, error) {
	if policy == nil || nonces == nil {
		return nil, pkierrors.Wrap("new_authorizer", pkierrors.ErrInvalidInput, "policy and nonce store are required")
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	return &Authorizer{policy: policy, nonces: nonces, now: time.Now, maxSkew: 2 * time.Minute}, nil
}

// Policy returns the enforced policy.
func (a *Authorizer) Policy() *Policy { return a.policy }

// SetClock overrides the time source (tests).
func (a *Authorizer) SetClock(now func() time.Time) { a.now = now }

// Authorize verifies req.Approvals and consumes their nonces on success.
func (a *Authorizer) Authorize(ctx context.Context, req Request) (*Decision, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deny := func(msg string) error {
		return pkierrors.Wrap("authorize", pkierrors.ErrAccessDenied, fmt.Sprintf("%s: %s", req.Action, msg))
	}
	if _, err := ParseAction(string(req.Action)); err != nil {
		return nil, err
	}
	if !digestPattern.MatchString(req.SubjectDigest) {
		return nil, deny("invalid subject digest")
	}
	quorum := a.policy.Quorum[req.Action]
	maxTTL, _ := a.policy.approvalTTL()
	now := a.now().UTC()

	approvers := map[string]*Approval{}
	var problems []string
	for i, ap := range req.Approvals {
		if ap == nil {
			continue
		}
		reject := func(msg string) {
			problems = append(problems, fmt.Sprintf("approval %d (%s): %s", i+1, ap.Operator, msg))
		}
		if err := ap.validateShape(); err != nil {
			reject(err.Error())
			continue
		}
		if ap.Action != req.Action {
			reject(fmt.Sprintf("approves %q, not %q", ap.Action, req.Action))
			continue
		}
		if ap.SubjectDigest != req.SubjectDigest {
			reject("approves a different subject (digest mismatch)")
			continue
		}
		op, ok := a.policy.Operator(ap.Operator)
		if !ok {
			reject("operator is not registered or is disabled")
			continue
		}
		if !a.policy.Permits(op, req.Action) {
			reject("operator's roles do not permit this action")
			continue
		}
		if ap.IssuedAt.After(now.Add(a.maxSkew)) {
			reject("approval is issued in the future")
			continue
		}
		if !now.Before(ap.ExpiresAt) {
			reject("approval has expired")
			continue
		}
		if ap.ExpiresAt.Sub(ap.IssuedAt) > maxTTL {
			reject("approval lifetime exceeds policy max_approval_ttl")
			continue
		}
		pub, err := pqcmldsa.ParsePublicKeyPKIXPEM([]byte(op.PublicKeyPEM))
		if err != nil {
			reject("operator public key is invalid")
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(ap.Signature)
		if err != nil {
			reject("signature is not base64")
			continue
		}
		if err := pqcmldsa.VerifySignature(pub, ap.signingPayload(), sig, &stdmldsa.Options{Context: approvalContext}); err != nil {
			reject("signature does not verify")
			continue
		}
		if _, dup := approvers[ap.Operator]; !dup {
			approvers[ap.Operator] = ap
		}
	}

	if len(approvers) < quorum {
		detail := fmt.Sprintf("%d of %d required distinct operator approvals (eligible: %s)", len(approvers), quorum, strings.Join(a.policy.EligibleOperators(req.Action), ", "))
		if len(problems) > 0 {
			detail += "; rejected: " + strings.Join(problems, "; ")
		}
		return nil, deny(detail)
	}

	ids := make([]string, 0, len(approvers))
	used := make([]UsedNonce, 0, len(approvers))
	for id, ap := range approvers {
		ids = append(ids, id)
		used = append(used, UsedNonce{Nonce: ap.Nonce, Operator: id, Action: ap.Action, ExpiresAt: ap.ExpiresAt, UsedAt: now})
	}
	sort.Strings(ids)
	if err := a.nonces.Consume(ctx, used); err != nil {
		if errors.Is(err, ErrReplay) {
			return nil, pkierrors.Wrap("authorize", errors.Join(pkierrors.ErrAccessDenied, err), string(req.Action))
		}
		return nil, err
	}
	return &Decision{
		Action:       req.Action,
		Operators:    ids,
		Quorum:       quorum,
		PolicyHash:   a.policy.Hash(),
		PolicySerial: a.policy.Serial,
	}, nil
}

// DigestBytes returns "sha256:<hex>" of data.
func DigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DigestFields returns a digest over ordered key/value pairs. Keys and values
// must not contain newlines or '='; the encoding is "k=v\n" per pair.
func DigestFields(kv ...string) (string, error) {
	if len(kv)%2 != 0 {
		return "", pkierrors.Wrap("digest_fields", pkierrors.ErrInvalidInput, "odd number of key/value arguments")
	}
	var b strings.Builder
	for i := 0; i < len(kv); i += 2 {
		k, v := kv[i], kv[i+1]
		if strings.ContainsAny(k, "\n\r=") || strings.ContainsAny(v, "\n\r") {
			return "", pkierrors.Wrap("digest_fields", pkierrors.ErrInvalidInput, "digest fields must not contain newlines")
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
		b.WriteByte('\n')
	}
	return DigestBytes([]byte(b.String())), nil
}
