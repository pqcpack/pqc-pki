package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"pqcpki/internal/audit"
	"pqcpki/internal/authz"
	"pqcpki/internal/certificate"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/revocation"
	"pqcpki/internal/sqlstore"
)

// These tests need a PostgreSQL server:
//
//	PQCPKI_TEST_PG_DSN_FILE=/path/to/dsn go test ./...
func openTestLedger(t *testing.T) (*sqlstore.DB, string) {
	t.Helper()
	dsnFile := os.Getenv("PQCPKI_TEST_PG_DSN_FILE")
	if dsnFile == "" {
		t.Skip("PQCPKI_TEST_PG_DSN_FILE not set")
	}
	dsn, err := sqlstore.ReadDSNFile(dsnFile)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sqlstore.Open(context.Background(), "pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, dsnFile
}

func uniqueIssuer(t *testing.T) string {
	return fmt.Sprintf("it-%d", time.Now().UnixNano())
}

func TestLedgerSerialUniquenessUnderContention(t *testing.T) {
	db, _ := openTestLedger(t)
	ctx := context.Background()
	issuer := uniqueIssuer(t)
	store := db.SerialStore()
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := store.Reserve(ctx, certificate.SerialAllocation{IssuerID: issuer, SerialHex: "ABCDEF01", AllocatedAt: time.Now()})
			if err != nil {
				t.Error(err)
				return
			}
			if ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("serial reserved %d times, want exactly 1", wins)
	}
	if has, err := store.Has(ctx, issuer, "abcdef01"); err != nil || !has {
		t.Fatalf("Has = %v, %v", has, err)
	}
}

func TestLedgerRevocationsAndCRLNumbers(t *testing.T) {
	db, _ := openTestLedger(t)
	ctx := context.Background()
	issuer := uniqueIssuer(t)
	store := db.RevocationStore()
	if err := store.Revoke(ctx, revocation.Entry{IssuerID: issuer, SerialHex: "0A:0B", RevokedAt: time.Now(), Reason: revocation.ReasonKeyCompromise, RevokedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(ctx, revocation.Entry{IssuerID: issuer, SerialHex: "a0b", RevokedAt: time.Now()}); !errors.Is(err, pkierrors.ErrAlreadyRevoked) {
		t.Fatalf("double revoke: %v", err)
	}
	e, err := store.Get(ctx, issuer, "A0B")
	if err != nil || e == nil || e.Reason != revocation.ReasonKeyCompromise || e.RevokedBy != "alice" {
		t.Fatalf("Get = %+v, %v", e, err)
	}
	var wg sync.WaitGroup
	nums := make(chan int64, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := store.NextCRLNumber(ctx, issuer)
			if err != nil {
				t.Error(err)
				return
			}
			nums <- n.Int64()
		}()
	}
	wg.Wait()
	close(nums)
	seen := map[int64]bool{}
	for n := range nums {
		if seen[n] {
			t.Fatalf("CRL number %d issued twice", n)
		}
		seen[n] = true
	}
	if len(seen) != 50 || !seen[1] || !seen[50] {
		t.Fatalf("CRL numbers not 1..50: %d values", len(seen))
	}
}

func TestLedgerNonceReplayIsAtomic(t *testing.T) {
	db, _ := openTestLedger(t)
	ctx := context.Background()
	store := db.NonceStore()
	base := fmt.Sprintf("%032x", time.Now().UnixNano())
	a := authz.UsedNonce{Nonce: base[:30] + "aa", Operator: "alice", Action: authz.ActionRootInit, ExpiresAt: time.Now().Add(time.Hour), UsedAt: time.Now()}
	b := a
	b.Nonce = base[:30] + "bb"
	if err := store.Consume(ctx, []authz.UsedNonce{a}); err != nil {
		t.Fatal(err)
	}
	// Batch containing a fresh nonce and a replayed one must fail as a whole.
	if err := store.Consume(ctx, []authz.UsedNonce{b, a}); !errors.Is(err, authz.ErrReplay) {
		t.Fatalf("replay not detected: %v", err)
	}
	// ...and must not have consumed the fresh nonce.
	if err := store.Consume(ctx, []authz.UsedNonce{b}); err != nil {
		t.Fatalf("fresh nonce was consumed by a failed batch: %v", err)
	}
}

// TestMultiProcessIssuanceSharedLedger runs many concurrent pqc-pki processes
// issuing Leaf certificates from one Intermediate with the shared SQL ledger
// and a shared audit log, then checks serial uniqueness and audit-chain integrity.
func TestMultiProcessIssuanceSharedLedger(t *testing.T) {
	_, dsnFile := openTestLedger(t)
	bin := filepath.Join(t.TempDir(), "pqc-pki-postgres")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	data := t.TempDir()
	env := append(os.Environ(), "PQC_PKI_DB_DRIVER=pgx", "PQC_PKI_DB_DSN_FILE="+dsnFile, "PQC_PKI_PROFILE=development")
	runBin := func(args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(args ...string) string {
		out, err := runBin(args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	work := t.TempDir()
	must("root", "init", "--dir", data, "--authorized-by", "it", "--common-name", "IT Root", "--org", "IntelliDiode")
	must("intermediate", "init", "--dir", data)
	must("intermediate", "create-csr", "--dir", data, "--common-name", "IT Issuing", "--org", "IntelliDiode", "--out", filepath.Join(work, "i.csr"))
	must("root", "sign-intermediate", "--dir", data, "--authorized-by", "it", "--csr", filepath.Join(work, "i.csr"), "--out", filepath.Join(work, "i.pem"))
	must("root", "export", "--dir", data, "--out", filepath.Join(work, "r.pem"))
	must("intermediate", "import-certificate", "--dir", data, "--cert", filepath.Join(work, "i.pem"), "--root", filepath.Join(work, "r.pem"))

	const procs = 24
	for i := 0; i < procs; i++ {
		must("leaf", "create-csr", "--dir", data, "--dns", fmt.Sprintf("p%d.intellidiode.local", i), "--csr-out", filepath.Join(work, fmt.Sprintf("p%d.csr", i)))
	}
	var wg sync.WaitGroup
	errs := make(chan error, procs)
	for i := 0; i < procs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out, err := runBin("leaf", "issue", "--dir", data, "--authorized-by", "it", "--cert-id", fmt.Sprintf("p%d", i),
				"--csr", filepath.Join(work, fmt.Sprintf("p%d.csr", i)), "--out", filepath.Join(work, fmt.Sprintf("p%d.pem", i)))
			if err != nil {
				errs <- fmt.Errorf("process %d: %v\n%s", i, err, out)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	serialRE := regexp.MustCompile(`Serial Number:\s+([0-9a-f]+)`)
	seen := map[string]bool{}
	for i := 0; i < procs; i++ {
		out := must("certificate", "inspect", "--cert", filepath.Join(work, fmt.Sprintf("p%d.pem", i)))
		m := serialRE.FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("no serial for p%d:\n%s", i, out)
		}
		if seen[m[1]] {
			t.Fatalf("duplicate serial %s", m[1])
		}
		seen[m[1]] = true
	}
	n, err := audit.VerifyAuditLogFile(filepath.Join(data, "audit", "audit.jsonl"))
	if err != nil {
		t.Fatalf("audit chain broken after concurrent processes: %v", err)
	}
	t.Logf("%d processes issued %d unique serials; audit chain intact with %d records", procs, len(seen), n)
}
