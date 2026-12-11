package tests

import (
	"context"
	"crypto/x509"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"

	"pqcpki/internal/audit"
	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/ca/leaf"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	"pqcpki/internal/keystore"
)

func BenchmarkMLDSA65KeyGen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA65); err != nil {
			b.Fatalf("GenerateKey failed: %v", err)
		}
	}
}

func BenchmarkLeafIssuanceAndChainVerifyMLDSA65(b *testing.B) {
	ctx := context.Background()
	base := b.TempDir()
	rootMgr, err := root.OpenManager(filepath.Join(base, "root"), keystore.BackendFile, audit.NopLogger{})
	if err != nil {
		b.Fatalf("root.OpenManager failed: %v", err)
	}
	rootIssued, err := rootMgr.Init(ctx, root.InitRequest{
		Subject:      certificate.SubjectConfig{CommonName: "Bench Root", Organization: "IntelliDiode"},
		Algorithm:    pqcmldsa.MLDSA65,
		AuthorizedBy: "bench",
	})
	if err != nil {
		b.Fatalf("root.Init failed: %v", err)
	}

	interMgr, err := intermediate.OpenManager(filepath.Join(base, "inter"), keystore.BackendFile, audit.NopLogger{})
	if err != nil {
		b.Fatalf("intermediate.OpenManager failed: %v", err)
	}
	if _, err := interMgr.Init(ctx, intermediate.InitRequest{Algorithm: pqcmldsa.MLDSA65}); err != nil {
		b.Fatalf("inter.Init failed: %v", err)
	}
	interCSR, err := interMgr.CreateCSR(ctx, intermediate.CreateCSRRequest{
		Subject: certificate.SubjectConfig{CommonName: "Bench Inter", Organization: "IntelliDiode"},
	})
	if err != nil {
		b.Fatalf("inter.CreateCSR failed: %v", err)
	}
	interIssued, err := rootMgr.SignIntermediateCSR(ctx, root.SignIntermediateRequest{
		CSRPEM:       interCSR.PEM,
		AuthorizedBy: "bench",
	})
	if err != nil {
		b.Fatalf("SignIntermediateCSR failed: %v", err)
	}
	if _, err := interMgr.ImportCertificate(ctx, intermediate.ImportCertificateRequest{
		CertPEM:      interIssued.PEM,
		RootCertPEM:  rootIssued.PEM,
		AuthorizedBy: "bench",
	}); err != nil {
		b.Fatalf("ImportCertificate failed: %v", err)
	}

	leafMgr, err := leaf.OpenManager(filepath.Join(base, "leaf"), keystore.BackendFile, audit.NopLogger{})
	if err != nil {
		b.Fatalf("leaf.OpenManager failed: %v", err)
	}
	csr, err := leafMgr.CreateKeyAndCSR(ctx, leaf.CreateCSRRequest{
		KeyID:       "bench.intellidiode.local",
		Algorithm:   pqcmldsa.MLDSA65,
		Subject:     certificate.SubjectConfig{CommonName: "bench.intellidiode.local"},
		DNSNames:    []string{"bench.intellidiode.local"},
		IPAddresses: []net.IP{net.ParseIP("192.168.1.50")},
	})
	if err != nil {
		b.Fatalf("CreateKeyAndCSR failed: %v", err)
	}

	policy := certificate.DefaultEnterpriseEnrollmentPolicy()
	sampleRes, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CertificateID: "bench-sample",
		CSRPEM:        csr.CreatedCSR.PEM,
		ProfileName:   certificate.ProfileServer,
		Authorizer:    policy,
		AuthorizedBy:  "bench",
	})
	if err != nil {
		b.Fatalf("sample IssueLeafFromCSR failed: %v", err)
	}

	var benchSeq int64
	b.Run("IssueLeaf", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			seq := int(atomic.AddInt64(&benchSeq, 1))
			if _, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
				CertificateID: formatBenchID(seq),
				CSRPEM:        csr.CreatedCSR.PEM,
				ProfileName:   certificate.ProfileServer,
				Authorizer:    policy,
				AuthorizedBy:  "bench",
			}); err != nil {
				b.Fatalf("IssueLeafFromCSR failed: %v", err)
			}
		}
	})

	b.Run("VerifyThreeTierChain", func(b *testing.B) {
		b.ReportAllocs()
		verifier := leafMgr.Verifier()
		for i := 0; i < b.N; i++ {
			if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
				Leaf:             sampleRes.Issued.Certificate,
				Intermediates:    []*x509.Certificate{interIssued.Certificate},
				Roots:            []*x509.Certificate{rootIssued.Certificate},
				DNSName:          "bench.intellidiode.local",
				KeyUsages:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				RequireThreeTier: true,
			}); err != nil {
				b.Fatalf("VerifyLeafCertificate failed: %v", err)
			}
		}
	})
}

func formatBenchID(i int) string {
	const digits = "0123456789"
	buf := make([]byte, 0, 20)
	buf = append(buf, "bench-leaf-"...)
	if i == 0 {
		return string(append(buf, '0'))
	}
	var rev [12]byte
	n := 0
	for i > 0 {
		rev[n] = digits[i%10]
		n++
		i /= 10
	}
	for k := n - 1; k >= 0; k-- {
		buf = append(buf, rev[k])
	}
	return string(buf)
}
