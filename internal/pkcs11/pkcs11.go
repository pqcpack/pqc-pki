// Package pkcs11 is a minimal, dependency-free PKCS#11 v3.2 binding exposing
// exactly what the PQC-PKI HSM key provider needs: token discovery, user
// login, ML-DSA key pair generation (CKM_ML_DSA_KEY_PAIR_GEN), object lookup,
// attribute reads, and pure ML-DSA signing (CKM_ML_DSA).
//
// The vendor PKCS#11 library is loaded at runtime with dlopen, so no HSM SDK is
// needed at build time. Builds without cgo get a stub that always fails closed.
package pkcs11

import (
	"errors"
	"fmt"
)

// PKCS#11 v3.2 constants (OASIS PKCS #11 Specification Version 3.2, pkcs11t.h).
const (
	CKO_PUBLIC_KEY  uint = 0x00000002
	CKO_PRIVATE_KEY uint = 0x00000003

	CKK_ML_DSA uint = 0x0000004a

	CKM_ML_DSA_KEY_PAIR_GEN uint = 0x0000001c
	CKM_ML_DSA              uint = 0x0000001d

	CKP_ML_DSA_44 uint = 0x00000001
	CKP_ML_DSA_65 uint = 0x00000002
	CKP_ML_DSA_87 uint = 0x00000003

	CKA_CLASS             uint = 0x00000000
	CKA_TOKEN             uint = 0x00000001
	CKA_PRIVATE           uint = 0x00000002
	CKA_LABEL             uint = 0x00000003
	CKA_VALUE             uint = 0x00000011
	CKA_KEY_TYPE          uint = 0x00000100
	CKA_ID                uint = 0x00000102
	CKA_SENSITIVE         uint = 0x00000103
	CKA_SIGN              uint = 0x00000108
	CKA_VERIFY            uint = 0x0000010a
	CKA_EXTRACTABLE       uint = 0x00000162
	CKA_LOCAL             uint = 0x00000163
	CKA_NEVER_EXTRACTABLE uint = 0x00000164
	CKA_ALWAYS_SENSITIVE  uint = 0x00000165
	CKA_PARAMETER_SET     uint = 0x0000061d

	CKF_TOKEN_PRESENT        uint = 0x00000001
	CKF_LOGIN_REQUIRED       uint = 0x00000004
	CKF_USER_PIN_INITIALIZED uint = 0x00000008
	CKF_TOKEN_INITIALIZED    uint = 0x00000400

	CKR_OK                           uint = 0x00000000
	CKR_ATTRIBUTE_TYPE_INVALID       uint = 0x00000012
	CKR_MECHANISM_INVALID            uint = 0x00000070
	CKR_PIN_INCORRECT                uint = 0x000000a0
	CKR_PIN_LOCKED                   uint = 0x000000a4
	CKR_SESSION_HANDLE_INVALID       uint = 0x000000b3
	CKR_TEMPLATE_INCONSISTENT        uint = 0x000000d1
	CKR_TOKEN_NOT_PRESENT            uint = 0x000000e0
	CKR_USER_ALREADY_LOGGED_IN       uint = 0x00000100
	CKR_USER_NOT_LOGGED_IN           uint = 0x00000101
	CKR_BUFFER_TOO_SMALL             uint = 0x00000150
	CKR_CRYPTOKI_ALREADY_INITIALIZED uint = 0x00000191
)

// ObjectHandle identifies a token object for the lifetime of the module.
type ObjectHandle uint64

// Sentinel errors.
var (
	// ErrUnavailable is returned when PKCS#11 support is not compiled in or
	// the module cannot be loaded.
	ErrUnavailable = errors.New("pkcs11: module unavailable")
	// ErrObjectNotFound is returned when no object matches a lookup.
	ErrObjectNotFound = errors.New("pkcs11: object not found")
	// ErrAmbiguousObject is returned when more than one object matches.
	ErrAmbiguousObject = errors.New("pkcs11: more than one object matches")
)

// Error is a PKCS#11 return value (CK_RV) from a named function.
type Error struct {
	Func string
	RV   uint
}

func (e *Error) Error() string {
	name, ok := rvNames[e.RV]
	if !ok {
		name = fmt.Sprintf("CKR_0x%08X", e.RV)
	}
	return fmt.Sprintf("pkcs11: %s failed: %s", e.Func, name)
}

var rvNames = map[uint]string{
	0x00000001: "CKR_CANCEL",
	0x00000002: "CKR_HOST_MEMORY",
	0x00000003: "CKR_SLOT_ID_INVALID",
	0x00000005: "CKR_GENERAL_ERROR",
	0x00000006: "CKR_FUNCTION_FAILED",
	0x00000007: "CKR_ARGUMENTS_BAD",
	0x00000010: "CKR_ATTRIBUTE_READ_ONLY",
	0x00000011: "CKR_ATTRIBUTE_SENSITIVE",
	0x00000012: "CKR_ATTRIBUTE_TYPE_INVALID",
	0x00000013: "CKR_ATTRIBUTE_VALUE_INVALID",
	0x00000020: "CKR_DATA_INVALID",
	0x00000021: "CKR_DATA_LEN_RANGE",
	0x00000030: "CKR_DEVICE_ERROR",
	0x00000031: "CKR_DEVICE_MEMORY",
	0x00000032: "CKR_DEVICE_REMOVED",
	0x00000054: "CKR_FUNCTION_NOT_SUPPORTED",
	0x00000060: "CKR_KEY_HANDLE_INVALID",
	0x00000063: "CKR_KEY_TYPE_INCONSISTENT",
	0x00000068: "CKR_KEY_FUNCTION_NOT_PERMITTED",
	0x00000070: "CKR_MECHANISM_INVALID",
	0x00000071: "CKR_MECHANISM_PARAM_INVALID",
	0x00000082: "CKR_OBJECT_HANDLE_INVALID",
	0x00000090: "CKR_OPERATION_ACTIVE",
	0x00000091: "CKR_OPERATION_NOT_INITIALIZED",
	0x000000a0: "CKR_PIN_INCORRECT",
	0x000000a1: "CKR_PIN_INVALID",
	0x000000a2: "CKR_PIN_LEN_RANGE",
	0x000000a3: "CKR_PIN_EXPIRED",
	0x000000a4: "CKR_PIN_LOCKED",
	0x000000b0: "CKR_SESSION_CLOSED",
	0x000000b1: "CKR_SESSION_COUNT",
	0x000000b3: "CKR_SESSION_HANDLE_INVALID",
	0x000000b5: "CKR_SESSION_READ_ONLY",
	0x000000d0: "CKR_TEMPLATE_INCOMPLETE",
	0x000000d1: "CKR_TEMPLATE_INCONSISTENT",
	0x000000e0: "CKR_TOKEN_NOT_PRESENT",
	0x000000e1: "CKR_TOKEN_NOT_RECOGNIZED",
	0x000000e2: "CKR_TOKEN_WRITE_PROTECTED",
	0x00000100: "CKR_USER_ALREADY_LOGGED_IN",
	0x00000101: "CKR_USER_NOT_LOGGED_IN",
	0x00000102: "CKR_USER_PIN_NOT_INITIALIZED",
	0x00000103: "CKR_USER_TYPE_INVALID",
	0x00000150: "CKR_BUFFER_TOO_SMALL",
	0x00000190: "CKR_CRYPTOKI_NOT_INITIALIZED",
	0x00000191: "CKR_CRYPTOKI_ALREADY_INITIALIZED",
}

// IsRV reports whether err is a PKCS#11 *Error with return value rv.
func IsRV(err error, rv uint) bool {
	var p11 *Error
	return errors.As(err, &p11) && p11.RV == rv
}

// Config selects a PKCS#11 module, token, and user PIN.
type Config struct {
	// ModulePath is the absolute path of the vendor PKCS#11 shared library.
	ModulePath string
	// TokenLabel selects the token by CKA label (preferred). If empty, SlotID is used.
	TokenLabel string
	// SlotID selects a slot when TokenLabel is empty; negative means "unset".
	SlotID int
	// PIN is the CKU_USER PIN. Open zeroes this slice after logging in.
	PIN []byte
	// Sessions is the session pool size (default 4).
	Sessions int
}

// TokenInfo is a non-secret summary of the selected token.
type TokenInfo struct {
	Label          string `json:"label"`
	Manufacturer   string `json:"manufacturer"`
	Model          string `json:"model"`
	SerialNumber   string `json:"serial_number"`
	SlotID         uint   `json:"slot_id"`
	CryptokiMajor  int    `json:"cryptoki_major"`
	CryptokiMinor  int    `json:"cryptoki_minor"`
	LibraryVersion string `json:"library_version"`
}

// zero overwrites b.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
