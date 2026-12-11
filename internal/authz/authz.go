// Package authz implements operator authentication, role-based access control,
// and M-of-N quorum approval for PQC-PKI CA operations.
//
// Model:
//   - Every operator owns an ML-DSA key pair (file or personal HSM token).
//     Only the public key is registered in the CA's access policy.
//   - To authorize a protected action an operator signs an Approval binding
//     (action, subject digest, nonce, short validity window). The subject
//     digest pins the exact object being approved, e.g. the SHA-256 of the
//     Intermediate CSR, so an approval cannot be reused for anything else.
//   - The CA verifies signatures against the policy, requires the operator to
//     hold a role permitting the action, counts DISTINCT operators against the
//     action's quorum, and consumes every nonce so approvals cannot be replayed.
//
// Threat model: this stops a single operator (or any local user without
// operator keys) from performing CA actions alone, and makes every action
// attributable to named key holders. It does not defend against an attacker
// with root on the CA host, who can rewrite the policy file; that is mitigated
// by OS hardening, HSM-side M-of-N activation, and remote WORM audit logging.
package authz

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

// Action names a protected CA operation.
type Action string

// Protected actions.
const (
	ActionRootInit              Action = "root.init"
	ActionRootSignIntermediate  Action = "root.sign-intermediate"
	ActionRootRevoke            Action = "root.revoke"
	ActionRootCRL               Action = "root.crl"
	ActionIntermediateIssueLeaf Action = "intermediate.issue-leaf"
	ActionIntermediateRevoke    Action = "intermediate.revoke"
	ActionIntermediateCRL       Action = "intermediate.crl"
	ActionKeyGenerate           Action = "key.generate"
	ActionKeyRotate             Action = "key.rotate"
	ActionPolicyUpdate          Action = "access.policy-update"
)

// AllActions lists every protected action.
func AllActions() []Action {
	return []Action{
		ActionRootInit, ActionRootSignIntermediate, ActionRootRevoke, ActionRootCRL,
		ActionIntermediateIssueLeaf, ActionIntermediateRevoke, ActionIntermediateCRL,
		ActionKeyGenerate, ActionKeyRotate, ActionPolicyUpdate,
	}
}

// ParseAction validates an action name.
func ParseAction(raw string) (Action, error) {
	a := Action(strings.TrimSpace(strings.ToLower(raw)))
	for _, known := range AllActions() {
		if a == known {
			return a, nil
		}
	}
	return "", pkierrors.Wrap("parse_action", pkierrors.ErrInvalidInput, fmt.Sprintf("unknown action %q", raw))
}

// DefaultRoles maps built-in roles to the actions they permit.
func DefaultRoles() map[string][]Action {
	return map[string][]Action{
		"root-officer":           {ActionRootInit, ActionRootSignIntermediate, ActionRootRevoke, ActionRootCRL},
		"ca-operator":            {ActionIntermediateIssueLeaf, ActionIntermediateRevoke, ActionIntermediateCRL},
		"registration-authority": {ActionIntermediateIssueLeaf},
		"crl-publisher":          {ActionRootCRL, ActionIntermediateCRL},
		"key-custodian":          {ActionKeyGenerate, ActionKeyRotate},
		"security-admin":         {ActionPolicyUpdate},
	}
}

// DefaultQuorum is the number of distinct operator approvals each action needs.
func DefaultQuorum() map[Action]int {
	return map[Action]int{
		ActionRootInit:              2,
		ActionRootSignIntermediate:  2,
		ActionRootRevoke:            2,
		ActionRootCRL:               1,
		ActionIntermediateIssueLeaf: 1,
		ActionIntermediateRevoke:    1,
		ActionIntermediateCRL:       1,
		ActionKeyGenerate:           1,
		ActionKeyRotate:             2,
		ActionPolicyUpdate:          2,
	}
}

// Operator is a registered key holder.
type Operator struct {
	ID           string   `json:"id"`
	Roles        []string `json:"roles"`
	PublicKeyPEM string   `json:"public_key_pem"`
	Disabled     bool     `json:"disabled,omitempty"`
}

// Policy is the CA access-control policy.
type Policy struct {
	Version        int                 `json:"version"`
	Serial         int                 `json:"serial"`
	Description    string              `json:"description,omitempty"`
	Operators      []Operator          `json:"operators"`
	Roles          map[string][]Action `json:"roles"`
	Quorum         map[Action]int      `json:"quorum"`
	MaxApprovalTTL string              `json:"max_approval_ttl"`
}

// MaxApprovalTTLLimit caps any policy's approval lifetime.
const MaxApprovalTTLLimit = 7 * 24 * time.Hour

// ParsePolicy decodes and validates a policy document.
func ParsePolicy(data []byte) (*Policy, error) {
	var p Policy
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, pkierrors.Wrap("parse_policy", pkierrors.ErrInvalidInput, fmt.Sprintf("invalid access policy JSON: %v", err))
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks structural and security invariants.
func (p *Policy) Validate() error {
	fail := func(msg string) error { return pkierrors.Wrap("validate_policy", pkierrors.ErrInvalidInput, msg) }
	if p.Version != 1 {
		return fail("policy version must be 1")
	}
	if p.Serial < 1 {
		return fail("policy serial must be >= 1")
	}
	if len(p.Roles) == 0 {
		return fail("policy must define roles")
	}
	known := map[Action]bool{}
	for _, a := range AllActions() {
		known[a] = true
	}
	for role, actions := range p.Roles {
		if err := filesystem.ValidateIdentifier(role); err != nil {
			return fail(fmt.Sprintf("invalid role name %q", role))
		}
		for _, a := range actions {
			if !known[a] {
				return fail(fmt.Sprintf("role %q references unknown action %q", role, a))
			}
		}
	}
	for _, a := range AllActions() {
		q, ok := p.Quorum[a]
		if !ok || q < 1 {
			return fail(fmt.Sprintf("quorum for %q must be >= 1", a))
		}
	}
	for a := range p.Quorum {
		if !known[a] {
			return fail(fmt.Sprintf("quorum references unknown action %q", a))
		}
	}
	ttl, err := p.approvalTTL()
	if err != nil {
		return err
	}
	if ttl <= 0 || ttl > MaxApprovalTTLLimit {
		return fail("max_approval_ttl must be positive and at most 168h")
	}
	seen := map[string]bool{}
	seenKeys := map[string]string{}
	for _, op := range p.Operators {
		if err := filesystem.ValidateIdentifier(op.ID); err != nil {
			return fail(fmt.Sprintf("invalid operator id %q", op.ID))
		}
		if seen[op.ID] {
			return fail(fmt.Sprintf("duplicate operator id %q", op.ID))
		}
		seen[op.ID] = true
		pub, err := pqcmldsa.ParsePublicKeyPKIXPEM([]byte(op.PublicKeyPEM))
		if err != nil {
			return fail(fmt.Sprintf("operator %q has an invalid ML-DSA public key", op.ID))
		}
		fp, _ := pqcmldsa.PublicKeyFingerprintSHA256(pub)
		if other, dup := seenKeys[fp]; dup {
			return fail(fmt.Sprintf("operators %q and %q share a public key (quorum would be meaningless)", other, op.ID))
		}
		seenKeys[fp] = op.ID
		if len(op.Roles) == 0 {
			return fail(fmt.Sprintf("operator %q has no roles", op.ID))
		}
		for _, r := range op.Roles {
			if _, ok := p.Roles[r]; !ok {
				return fail(fmt.Sprintf("operator %q has undefined role %q", op.ID, r))
			}
		}
	}
	return nil
}

func (p *Policy) approvalTTL() (time.Duration, error) {
	ttl, err := time.ParseDuration(strings.TrimSpace(p.MaxApprovalTTL))
	if err != nil {
		return 0, pkierrors.Wrap("validate_policy", pkierrors.ErrInvalidInput, "max_approval_ttl must be a Go duration such as 1h")
	}
	return ttl, nil
}

// Operator returns the enabled operator with id.
func (p *Policy) Operator(id string) (*Operator, bool) {
	for i := range p.Operators {
		if p.Operators[i].ID == id && !p.Operators[i].Disabled {
			return &p.Operators[i], true
		}
	}
	return nil, false
}

// Permits reports whether op holds a role permitting action.
func (p *Policy) Permits(op *Operator, action Action) bool {
	for _, r := range op.Roles {
		for _, a := range p.Roles[r] {
			if a == action {
				return true
			}
		}
	}
	return false
}

// EligibleOperators lists enabled operators permitted to approve action.
func (p *Policy) EligibleOperators(action Action) []string {
	var out []string
	for i := range p.Operators {
		op := &p.Operators[i]
		if !op.Disabled && p.Permits(op, action) {
			out = append(out, op.ID)
		}
	}
	sort.Strings(out)
	return out
}

// Hash returns the SHA-256 of the canonical JSON encoding of the policy.
func (p *Policy) Hash() string {
	data, _ := json.Marshal(p)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NewDefaultPolicy builds a serial-1 policy with built-in roles and quorums.
func NewDefaultPolicy(operators []Operator) *Policy {
	return &Policy{
		Version:        1,
		Serial:         1,
		Operators:      operators,
		Roles:          DefaultRoles(),
		Quorum:         DefaultQuorum(),
		MaxApprovalTTL: "1h",
	}
}
