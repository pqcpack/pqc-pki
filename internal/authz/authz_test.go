package authz

import (
	"context"
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
)

type testOperator struct {
	id     string
	signer crypto.Signer
	op     Operator
}

func newTestOperator(t *testing.T, id string, roles ...string) testOperator {
	t.Helper()
	pair, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, _ := pqcmldsa.MarshalPublicKeyPKIXPEM(pair.PublicKey)
	return testOperator{id: id, signer: pair.PrivateKey, op: Operator{ID: id, Roles: roles, PublicKeyPEM: string(pubPEM)}}
}

func setup(t *testing.T) (*Authorizer, map[string]testOperator) {
	t.Helper()
	ops := map[string]testOperator{
		"alice": newTestOperator(t, "alice", "root-officer"),
		"bob":   newTestOperator(t, "bob", "root-officer"),
		"carol": newTestOperator(t, "carol", "ca-operator"),
		"dave":  newTestOperator(t, "dave", "root-officer"),
	}
	var list []Operator
	for _, o := range ops {
		list = append(list, o.op)
	}
	policy := NewDefaultPolicy(list)
	policy.Operators[indexOf(policy, "dave")].Disabled = true
	nonces, err := NewFileNonceStore(filepath.Join(t.TempDir(), "access"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAuthorizer(policy, nonces)
	if err != nil {
		t.Fatal(err)
	}
	return a, ops
}

func indexOf(p *Policy, id string) int {
	for i, op := range p.Operators {
		if op.ID == id {
			return i
		}
	}
	return -1
}

func approve(t *testing.T, o testOperator, action Action, digest string, ttl time.Duration, now time.Time) *Approval {
	t.Helper()
	ap, err := SignApproval(o.id, action, digest, ttl, o.signer, now)
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

func TestQuorumAndAttacks(t *testing.T) {
	ctx := context.Background()
	a, ops := setup(t)
	now := time.Now()
	digest := DigestBytes([]byte("intermediate CSR DER"))
	other := DigestBytes([]byte("attacker CSR DER"))
	act := ActionRootSignIntermediate

	denied := func(name string, req Request) {
		t.Helper()
		if _, err := a.Authorize(ctx, req); !errors.Is(err, pkierrors.ErrAccessDenied) {
			t.Fatalf("%s: expected ErrAccessDenied, got %v", name, err)
		}
	}

	denied("single approval below quorum", Request{Action: act, SubjectDigest: digest,
		Approvals: []*Approval{approve(t, ops["alice"], act, digest, time.Hour, now)}})

	dup := approve(t, ops["alice"], act, digest, time.Hour, now)
	denied("same operator twice", Request{Action: act, SubjectDigest: digest,
		Approvals: []*Approval{dup, approve(t, ops["alice"], act, digest, time.Hour, now)}})

	denied("approval for another subject", Request{Action: act, SubjectDigest: digest,
		Approvals: []*Approval{approve(t, ops["alice"], act, digest, time.Hour, now), approve(t, ops["bob"], act, other, time.Hour, now)}})

	denied("approval for another action", Request{Action: act, SubjectDigest: digest,
		Approvals: []*Approval{approve(t, ops["alice"], act, digest, time.Hour, now), approve(t, ops["bob"], ActionRootRevoke, digest, time.Hour, now)}})

	denied("operator without role", Request{Action: act, SubjectDigest: digest,
		Approvals: []*Approval{approve(t, ops["alice"], act, digest, time.Hour, now), approve(t, ops["carol"], act, digest, time.Hour, now)}})

	denied("disabled operator", Request{Action: act, SubjectDigest: digest,
		Approvals: []*Approval{approve(t, ops["alice"], act, digest, time.Hour, now), approve(t, ops["dave"], act, digest, time.Hour, now)}})

	denied("expired approval", Request{Action: act, SubjectDigest: digest,
		Approvals: []*Approval{approve(t, ops["alice"], act, digest, time.Hour, now), approve(t, ops["bob"], act, digest, 30*time.Minute, now.Add(-time.Hour))}})

	denied("lifetime above policy max", Request{Action: act, SubjectDigest: digest,
		Approvals: []*Approval{approve(t, ops["alice"], act, digest, time.Hour, now), approve(t, ops["bob"], act, digest, 2*time.Hour, now)}})

	forged := approve(t, ops["bob"], act, digest, time.Hour, now)
	forged.Operator = "alice" // re-labelled signature must not verify under alice's key
	denied("forged operator label", Request{Action: act, SubjectDigest: digest,
		Approvals: []*Approval{forged, approve(t, ops["bob"], act, digest, time.Hour, now)}})

	// Valid quorum succeeds and attributes both operators.
	good := []*Approval{approve(t, ops["alice"], act, digest, time.Hour, now), approve(t, ops["bob"], act, digest, time.Hour, now)}
	dec, err := a.Authorize(ctx, Request{Action: act, SubjectDigest: digest, Approvals: good})
	if err != nil {
		t.Fatalf("valid quorum rejected: %v", err)
	}
	if dec.AuthorizedBy() != "alice+bob" || dec.Quorum != 2 || dec.PolicyHash == "" {
		t.Fatalf("unexpected decision %+v", dec)
	}

	// Replaying the same approvals is refused.
	if _, err := a.Authorize(ctx, Request{Action: act, SubjectDigest: digest, Approvals: good}); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay rejection, got %v", err)
	}
}

func TestPolicyValidationRejectsSharedKeysAndBadQuorum(t *testing.T) {
	a := newTestOperator(t, "alice", "root-officer")
	b := a
	b.op.ID = "bob"
	p := NewDefaultPolicy([]Operator{a.op, b.op})
	if err := p.Validate(); err == nil {
		t.Fatal("expected shared public key to be rejected")
	}
	p = NewDefaultPolicy([]Operator{a.op})
	p.Quorum[ActionRootInit] = 0
	if err := p.Validate(); err == nil {
		t.Fatal("expected quorum 0 to be rejected")
	}
}

func TestLoadPolicyRejectsWritableFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "access")
	op := newTestOperator(t, "alice", "root-officer")
	path := PolicyPath(dir)
	if err := WritePolicyFile(path, NewDefaultPolicy([]Operator{op.op}), false); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicyFile(path); err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicyFile(path); !errors.Is(err, pkierrors.ErrInsecurePermissions) {
		t.Fatalf("expected insecure permission rejection, got %v", err)
	}
}

func FuzzParseApproval(f *testing.F) {
	f.Add([]byte(`{"version":1,"operator":"a","action":"root.init","subject_digest":"sha256:00","nonce":"00","issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T01:00:00Z","signature":"AA=="}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ap, err := ParseApproval(data)
		if err == nil && ap.validateShape() != nil {
			t.Fatal("ParseApproval accepted an invalid approval")
		}
	})
}

func FuzzParsePolicy(f *testing.F) {
	f.Add([]byte(`{"version":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParsePolicy(data)
		if err == nil && p.Validate() != nil {
			t.Fatal("ParsePolicy accepted an invalid policy")
		}
	})
}
