package certificate_test

import (
	"context"
	"errors"
	"math/big"
	"path/filepath"
	"sync"
	"testing"

	"pqcpki/internal/audit"
	"pqcpki/internal/certificate"
	pkierrors "pqcpki/internal/errors"
)

func TestValidateSerialRFC5280(t *testing.T) {
	if err := certificate.ValidateSerialRFC5280(big.NewInt(0)); !errors.Is(err, pkierrors.ErrInvalidSerial) {
		t.Fatalf("expected zero serial to be rejected, got %v", err)
	}
	if err := certificate.ValidateSerialRFC5280(big.NewInt(-1)); !errors.Is(err, pkierrors.ErrInvalidSerial) {
		t.Fatalf("expected negative serial to be rejected, got %v", err)
	}
	// 20 bytes with MSB set requires 21 DER octets (0x00 prefix + 20 bytes) -> invalid.
	tooLong := make([]byte, 20)
	tooLong[0] = 0x80
	if err := certificate.ValidateSerialRFC5280(new(big.Int).SetBytes(tooLong)); !errors.Is(err, pkierrors.ErrInvalidSerial) {
		t.Fatalf("expected 20-byte MSB-set serial to exceed 20 DER octets, got %v", err)
	}
	// 20 bytes with MSB clear fits within 20 octets -> valid.
	validMax := make([]byte, 20)
	validMax[0] = 0x7f
	if err := certificate.ValidateSerialRFC5280(new(big.Int).SetBytes(validMax)); err != nil {
		t.Fatalf("expected 20-byte MSB-clear serial to be valid, got %v", err)
	}
}

func TestSerialNumberManagerPersistenceAndConcurrency(t *testing.T) {
	ctx := context.Background()
	serialDir := filepath.Join(t.TempDir(), "serials")
	store, err := certificate.NewFileSerialStore(serialDir)
	if err != nil {
		t.Fatalf("NewFileSerialStore failed: %v", err)
	}
	auditor := &audit.MemoryLogger{}
	mgr, err := certificate.NewSerialNumberManager(store, auditor)
	if err != nil {
		t.Fatalf("NewSerialNumberManager failed: %v", err)
	}

	const workers = 8
	const perWorker = 10
	var mu sync.Mutex
	seen := make(map[string]struct{}, workers*perWorker)
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				s, err := mgr.Allocate(ctx, "root-ca", "root-ca")
				if err != nil {
					t.Errorf("Allocate failed: %v", err)
					return
				}
				if err := certificate.ValidateSerialRFC5280(s); err != nil {
					t.Errorf("allocated invalid serial: %v", err)
				}
				hexStr := certificate.FormatSerialHex(s)
				mu.Lock()
				if _, dup := seen[hexStr]; dup {
					t.Errorf("duplicate serial allocated: %s", hexStr)
				}
				seen[hexStr] = struct{}{}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	// Verify persistence across restart using a new FileSerialStore instance.
	reloadedStore, err := certificate.NewFileSerialStore(serialDir)
	if err != nil {
		t.Fatalf("reloaded NewFileSerialStore failed: %v", err)
	}
	list, err := reloadedStore.List(ctx, "root-ca")
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(list) != workers*perWorker {
		t.Fatalf("expected %d persisted serials, got %d", workers*perWorker, len(list))
	}
	reserved, err := reloadedStore.Reserve(ctx, list[0])
	if err != nil || reserved {
		t.Fatalf("expected duplicate serial re-reservation after restart to return false, got reserved=%v err=%v", reserved, err)
	}
	if len(auditor.Events()) != workers*perWorker {
		t.Fatalf("expected %d audit events, got %d", workers*perWorker, len(auditor.Events()))
	}
}

type collisionInjectingStore struct {
	mu           sync.Mutex
	failAttempts int
	calls        int
	reserved     map[string]certificate.SerialAllocation
}

func (s *collisionInjectingStore) BackendName() string     { return "mock" }
func (s *collisionInjectingStore) IsDevelopmentOnly() bool { return true }
func (s *collisionInjectingStore) Reserve(_ context.Context, alloc certificate.SerialAllocation) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.calls <= s.failAttempts {
		return false, nil
	}
	s.reserved[alloc.SerialHex] = alloc
	return true, nil
}
func (s *collisionInjectingStore) Has(_ context.Context, _, serialHex string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.reserved[serialHex]
	return ok, nil
}
func (s *collisionInjectingStore) List(_ context.Context, _ string) ([]certificate.SerialAllocation, error) {
	return nil, nil
}

func TestSerialNumberManagerCollisionRetry(t *testing.T) {
	store := &collisionInjectingStore{
		failAttempts: 3,
		reserved:     make(map[string]certificate.SerialAllocation),
	}
	mgr, err := certificate.NewSerialNumberManager(store, nil)
	if err != nil {
		t.Fatalf("NewSerialNumberManager failed: %v", err)
	}
	s, err := mgr.Allocate(context.Background(), "root-ca", "root-ca")
	if err != nil {
		t.Fatalf("expected collision retry to succeed, got %v", err)
	}
	if s.Sign() <= 0 || store.calls != 4 {
		t.Fatalf("expected 4 reserve calls and positive serial, got calls=%d serial=%v", store.calls, s)
	}
}
