package keystore

import (
	"context"
	stdmldsa "crypto/mldsa"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/pkcs11"
)

// fakeToken is an in-memory PKCS#11 token used to unit test HSMKeyProvider
// logic without cgo. Real-token behavior is covered by TestHSMProviderRealToken.
type fakeToken struct {
	mu          sync.Mutex
	next        pkcs11.ObjectHandle
	objects     map[pkcs11.ObjectHandle]*fakeObject
	extractable bool // simulate a misconfigured token that creates extractable keys
}

type fakeObject struct {
	class uint
	id    string
	priv  *stdmldsa.PrivateKey
	pub   *stdmldsa.PublicKey
	param uint
}

func newFakeToken() *fakeToken {
	return &fakeToken{next: 1, objects: map[pkcs11.ObjectHandle]*fakeObject{}}
}

func (t *fakeToken) Info() pkcs11.TokenInfo {
	return pkcs11.TokenInfo{Label: "fake", SerialNumber: "0001"}
}
func (t *fakeToken) Close() error { return nil }

func (t *fakeToken) GenerateMLDSAKeyPair(paramSet uint, label string, id []byte) (pkcs11.ObjectHandle, pkcs11.ObjectHandle, error) {
	params := map[uint]stdmldsa.Parameters{
		pkcs11.CKP_ML_DSA_44: stdmldsa.MLDSA44(),
		pkcs11.CKP_ML_DSA_65: stdmldsa.MLDSA65(),
		pkcs11.CKP_ML_DSA_87: stdmldsa.MLDSA87(),
	}[paramSet]
	priv, err := stdmldsa.GenerateKey(params)
	if err != nil {
		return 0, 0, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	pubH, privH := t.next, t.next+1
	t.next += 2
	t.objects[pubH] = &fakeObject{class: pkcs11.CKO_PUBLIC_KEY, id: string(id), pub: priv.PublicKey(), param: paramSet}
	t.objects[privH] = &fakeObject{class: pkcs11.CKO_PRIVATE_KEY, id: string(id), priv: priv, pub: priv.PublicKey(), param: paramSet}
	return pubH, privH, nil
}

func (t *fakeToken) FindObject(class uint, id []byte) (pkcs11.ObjectHandle, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var found []pkcs11.ObjectHandle
	for h, o := range t.objects {
		if o.class == class && o.id == string(id) {
			found = append(found, h)
		}
	}
	switch len(found) {
	case 0:
		return 0, pkcs11.ErrObjectNotFound
	case 1:
		return found[0], nil
	}
	return 0, pkcs11.ErrAmbiguousObject
}

func ulong(v uint) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(v))
	return b
}

func boolAttr(v bool) []byte {
	if v {
		return []byte{1}
	}
	return []byte{0}
}

func (t *fakeToken) Attribute(h pkcs11.ObjectHandle, attr uint) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	o, ok := t.objects[h]
	if !ok {
		return nil, &pkcs11.Error{Func: "C_GetAttributeValue", RV: 0x82}
	}
	switch attr {
	case pkcs11.CKA_VALUE:
		if o.class == pkcs11.CKO_PRIVATE_KEY {
			return nil, &pkcs11.Error{Func: "C_GetAttributeValue", RV: 0x11} // CKR_ATTRIBUTE_SENSITIVE
		}
		return o.pub.Bytes(), nil
	case pkcs11.CKA_PARAMETER_SET:
		return ulong(o.param), nil
	case pkcs11.CKA_KEY_TYPE:
		return ulong(pkcs11.CKK_ML_DSA), nil
	case pkcs11.CKA_SENSITIVE, pkcs11.CKA_ALWAYS_SENSITIVE:
		return boolAttr(!t.extractable), nil
	case pkcs11.CKA_EXTRACTABLE:
		return boolAttr(t.extractable), nil
	case pkcs11.CKA_NEVER_EXTRACTABLE:
		return boolAttr(!t.extractable), nil
	case pkcs11.CKA_SIGN, pkcs11.CKA_LOCAL:
		return boolAttr(true), nil
	}
	return nil, &pkcs11.Error{Func: "C_GetAttributeValue", RV: pkcs11.CKR_ATTRIBUTE_TYPE_INVALID}
}

func (t *fakeToken) Sign(key pkcs11.ObjectHandle, ctx, msg []byte, _ int) ([]byte, error) {
	t.mu.Lock()
	o, ok := t.objects[key]
	t.mu.Unlock()
	if !ok || o.priv == nil {
		return nil, &pkcs11.Error{Func: "C_Sign", RV: 0x60}
	}
	var opts *stdmldsa.Options
	if len(ctx) > 0 {
		opts = &stdmldsa.Options{Context: string(ctx)}
	}
	return o.priv.Sign(nil, msg, opts)
}

func (t *fakeToken) Destroy(h pkcs11.ObjectHandle) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.objects, h)
	return nil
}

func TestHSMProviderLifecycleWithFakeToken(t *testing.T) {
	ctx := context.Background()
	p, err := newHSMKeyProviderWithToken(t.TempDir(), newFakeToken())
	if err != nil {
		t.Fatal(err)
	}
	km, err := NewKeyManager(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range pqcmldsa.SupportedAlgorithms() {
		res, err := km.GenerateKey(ctx, KeyGenerationRequest{KeyID: "k-" + string(alg), Algorithm: alg, Role: "root"})
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", alg, err)
		}
		if res.Metadata.Exportable || res.Metadata.StorageSecurityLevel != SecurityLevelHSMNonExportable || res.Metadata.HSMObjectID == "" {
			t.Fatalf("unexpected HSM metadata: %+v", res.Metadata)
		}
		if _, err := km.VerifyKey(ctx, res.Reference, nil); err != nil {
			t.Fatalf("VerifyKey(%s): %v", alg, err)
		}
		// FIPS 204 context strings are forwarded to the token.
		signer, err := km.GetSigner(ctx, res.Reference)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := pqcmldsa.SignMessage(signer, []byte("m"), &stdmldsa.Options{Context: "pqcpki-test"})
		if err != nil {
			t.Fatal(err)
		}
		if err := pqcmldsa.VerifySignature(signer.Public(), []byte("m"), sig, &stdmldsa.Options{Context: "pqcpki-test"}); err != nil {
			t.Fatalf("context signature did not verify: %v", err)
		}
	}

	// Rotation keeps the old object but marks it rotated.
	rotated, err := km.RotateKey(ctx, km.ReferenceFor("k-ML-DSA-65"), KeyGenerationRequest{KeyID: "k-65-v2"})
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Metadata.Algorithm != pqcmldsa.MLDSA65 {
		t.Fatalf("rotation algorithm = %s", rotated.Metadata.Algorithm)
	}
	if _, err := km.GetSigner(ctx, km.ReferenceFor("k-ML-DSA-65")); !errors.Is(err, pkierrors.ErrKeyNotActive) {
		t.Fatalf("expected rotated key to be inactive, got %v", err)
	}
	keys, err := km.ListKeys(ctx)
	if err != nil || len(keys) != 4 {
		t.Fatalf("ListKeys = %d keys, err %v", len(keys), err)
	}
}

func TestHSMProviderRejectsExtractableKeys(t *testing.T) {
	tok := newFakeToken()
	tok.extractable = true
	p, err := newHSMKeyProviderWithToken(t.TempDir(), tok)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = p.Generate(context.Background(), KeyGenerationRequest{KeyID: "bad", Algorithm: pqcmldsa.MLDSA65})
	if !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected policy violation for extractable key, got %v", err)
	}
	if len(tok.objects) != 0 {
		t.Fatalf("rejected key objects were not destroyed: %d remain", len(tok.objects))
	}
}

func TestHSMProviderDetectsMetadataTampering(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p, err := newHSMKeyProviderWithToken(dir, newFakeToken())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Generate(ctx, KeyGenerationRequest{KeyID: "a", Algorithm: pqcmldsa.MLDSA65}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Generate(ctx, KeyGenerationRequest{KeyID: "b", Algorithm: pqcmldsa.MLDSA65}); err != nil {
		t.Fatal(err)
	}
	// Point key "a" metadata at key "b"'s token object: the fingerprint binding must catch it.
	metaA, _ := p.GetMetadata(ctx, KeyReference{KeyID: "a"})
	metaB, _ := p.GetMetadata(ctx, KeyReference{KeyID: "b"})
	metaA.HSMObjectID = metaB.HSMObjectID
	data, _ := marshalKeyMetadata(metaA)
	if err := os.WriteFile(filepath.Join(dir, "hsm-metadata", "a.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetSigner(ctx, KeyReference{KeyID: "a"}); !errors.Is(err, pkierrors.ErrCorruptedKey) {
		t.Fatalf("expected fingerprint mismatch to be detected, got %v", err)
	}
}

func TestOpenKeyProviderHSMRequiresModule(t *testing.T) {
	_, err := OpenKeyProvider(ProviderOptions{Backend: BackendHSM, BaseDir: t.TempDir(), HSM: &HSMOptions{}})
	if !errors.Is(err, pkierrors.ErrHSMUnavailable) {
		t.Fatalf("expected ErrHSMUnavailable, got %v", err)
	}
}

// TestHSMProviderRealToken runs against a real PKCS#11 v3.2 module when
// PQC_PKI_TEST_PKCS11_MODULE, PQC_PKI_TEST_PKCS11_TOKEN and
// PQC_PKI_TEST_PKCS11_PIN are set (see scripts/hsm/run-hsm-tests.sh).
func TestHSMProviderRealToken(t *testing.T) {
	module := os.Getenv("PQC_PKI_TEST_PKCS11_MODULE")
	if module == "" {
		t.Skip("PQC_PKI_TEST_PKCS11_MODULE not set; skipping real PKCS#11 token test")
	}
	if !pkcs11.Available() {
		t.Fatal("PKCS#11 module configured but binary built without cgo")
	}
	slot := -1
	if raw := os.Getenv("PQC_PKI_TEST_PKCS11_SLOT"); raw != "" {
		slot, _ = strconv.Atoi(raw)
	}
	ctx := context.Background()
	p, err := NewHSMKeyProvider(t.TempDir(), HSMOptions{
		ModulePath: module,
		TokenLabel: os.Getenv("PQC_PKI_TEST_PKCS11_TOKEN"),
		SlotID:     slot,
		PIN:        []byte(os.Getenv("PQC_PKI_TEST_PKCS11_PIN")),
	})
	if err != nil {
		t.Fatalf("NewHSMKeyProvider: %v", err)
	}
	defer p.Close()
	t.Logf("token: %+v", p.TokenInfo())
	km, err := NewKeyManager(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range pqcmldsa.SupportedAlgorithms() {
		id := "it-" + string(alg) + "-" + strconv.Itoa(os.Getpid())
		res, err := km.GenerateKey(ctx, KeyGenerationRequest{KeyID: id, Algorithm: alg, Role: "test"})
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", alg, err)
		}
		if _, err := km.VerifyKey(ctx, res.Reference, nil); err != nil {
			t.Fatalf("VerifyKey(%s): %v", alg, err)
		}
		signer, err := km.GetSigner(ctx, res.Reference)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := pqcmldsa.SignMessage(signer, []byte("ctx"), &stdmldsa.Options{Context: "pqcpki"})
		if err != nil {
			t.Fatalf("context sign (%s): %v", alg, err)
		}
		if err := pqcmldsa.VerifySignature(res.PublicKey, []byte("ctx"), sig, &stdmldsa.Options{Context: "pqcpki"}); err != nil {
			t.Fatalf("context verify (%s): %v", alg, err)
		}
	}
}
