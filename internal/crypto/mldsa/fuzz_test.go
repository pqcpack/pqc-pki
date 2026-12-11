package mldsa_test

import (
	"testing"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
)

func FuzzParsePrivateKeyPKCS8PEM(f *testing.F) {
	pair, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA65)
	if err == nil {
		if pemBytes, err := pqcmldsa.MarshalPrivateKeyPKCS8PEM(pair.PrivateKey); err == nil {
			f.Add(pemBytes)
		}
	}
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	f.Add([]byte("not-a-pem"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := pqcmldsa.ParsePrivateKeyPKCS8PEM(data)
		if err == nil && key == nil {
			t.Fatalf("ParsePrivateKeyPKCS8PEM returned nil key with nil error")
		}
	})
}

func FuzzParsePublicKeyPKIXPEM(f *testing.F) {
	pair, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA44)
	if err == nil {
		if pemBytes, err := pqcmldsa.MarshalPublicKeyPKIXPEM(pair.PublicKey); err == nil {
			f.Add(pemBytes)
		}
	}
	f.Add([]byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"))
	f.Add([]byte("garbage"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		pub, err := pqcmldsa.ParsePublicKeyPKIXPEM(data)
		if err == nil && pub == nil {
			t.Fatalf("ParsePublicKeyPKIXPEM returned nil public key with nil error")
		}
	})
}
