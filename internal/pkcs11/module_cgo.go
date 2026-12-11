//go:build cgo && (linux || darwin || freebsd)

package pkcs11

/*
#cgo linux LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

// Minimal PKCS#11 v3.2 type declarations (Unix ABI: default struct packing,
// CK_ULONG == unsigned long). Only the pieces this binding uses are declared.
typedef unsigned char CK_BYTE;
typedef unsigned char CK_BBOOL;
typedef unsigned long CK_ULONG;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_FLAGS;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_OBJECT_HANDLE;
typedef CK_ULONG CK_ATTRIBUTE_TYPE;
typedef CK_ULONG CK_MECHANISM_TYPE;
typedef CK_ULONG CK_USER_TYPE;

typedef struct { CK_BYTE major; CK_BYTE minor; } CK_VERSION;

typedef struct {
	CK_VERSION cryptokiVersion;
	CK_BYTE manufacturerID[32];
	CK_FLAGS flags;
	CK_BYTE libraryDescription[32];
	CK_VERSION libraryVersion;
} CK_INFO;

typedef struct {
	CK_BYTE label[32];
	CK_BYTE manufacturerID[32];
	CK_BYTE model[16];
	CK_BYTE serialNumber[16];
	CK_FLAGS flags;
	CK_ULONG ulMaxSessionCount;
	CK_ULONG ulSessionCount;
	CK_ULONG ulMaxRwSessionCount;
	CK_ULONG ulRwSessionCount;
	CK_ULONG ulMaxPinLen;
	CK_ULONG ulMinPinLen;
	CK_ULONG ulTotalPublicMemory;
	CK_ULONG ulFreePublicMemory;
	CK_ULONG ulTotalPrivateMemory;
	CK_ULONG ulFreePrivateMemory;
	CK_VERSION hardwareVersion;
	CK_VERSION firmwareVersion;
	CK_BYTE utcTime[16];
} CK_TOKEN_INFO;

typedef struct { CK_ATTRIBUTE_TYPE type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_MECHANISM_TYPE mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_ULONG hedgeVariant; CK_BYTE *pContext; CK_ULONG ulContextLen; } CK_SIGN_ADDITIONAL_CONTEXT;

typedef struct {
	void *CreateMutex; void *DestroyMutex; void *LockMutex; void *UnlockMutex;
	CK_FLAGS flags; void *pReserved;
} CK_C_INITIALIZE_ARGS;

// CK_FUNCTION_LIST: version followed by the 68 PKCS#11 v2.x entry points in
// specification order. The binding indexes into fns[] (see FN_* below).
typedef struct { CK_VERSION version; void *fns[68]; } CK_FUNCTION_LIST;

enum {
	FN_Initialize = 0, FN_Finalize = 1, FN_GetInfo = 2, FN_GetSlotList = 4,
	FN_GetTokenInfo = 6, FN_GetMechanismList = 7, FN_OpenSession = 12,
	FN_CloseSession = 13, FN_Login = 18, FN_DestroyObject = 22,
	FN_GetAttributeValue = 24, FN_FindObjectsInit = 26, FN_FindObjects = 27,
	FN_FindObjectsFinal = 28, FN_SignInit = 42, FN_Sign = 43, FN_GenerateKeyPair = 59
};

typedef CK_RV (*fn_Initialize)(void*);
typedef CK_RV (*fn_Finalize)(void*);
typedef CK_RV (*fn_GetInfo)(CK_INFO*);
typedef CK_RV (*fn_GetSlotList)(CK_BBOOL, CK_SLOT_ID*, CK_ULONG*);
typedef CK_RV (*fn_GetTokenInfo)(CK_SLOT_ID, CK_TOKEN_INFO*);
typedef CK_RV (*fn_GetMechanismList)(CK_SLOT_ID, CK_MECHANISM_TYPE*, CK_ULONG*);
typedef CK_RV (*fn_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
typedef CK_RV (*fn_CloseSession)(CK_SESSION_HANDLE);
typedef CK_RV (*fn_Login)(CK_SESSION_HANDLE, CK_USER_TYPE, CK_BYTE*, CK_ULONG);
typedef CK_RV (*fn_DestroyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
typedef CK_RV (*fn_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
typedef CK_RV (*fn_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
typedef CK_RV (*fn_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE*, CK_ULONG, CK_ULONG*);
typedef CK_RV (*fn_FindObjectsFinal)(CK_SESSION_HANDLE);
typedef CK_RV (*fn_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
typedef CK_RV (*fn_Sign)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
typedef CK_RV (*fn_GenerateKeyPair)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_ATTRIBUTE*, CK_ULONG,
                                    CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*, CK_OBJECT_HANDLE*);
typedef CK_RV (*fn_GetFunctionList)(CK_FUNCTION_LIST**);

#define CKF_OS_LOCKING_OK 0x2UL
#define CKF_RW_SESSION 0x2UL
#define CKF_SERIAL_SESSION 0x4UL

static void* p11_load(const char* path, CK_FUNCTION_LIST** out, char* errbuf, size_t errlen) {
	void* h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (h == NULL) {
		const char* e = dlerror();
		strncpy(errbuf, e ? e : "dlopen failed", errlen - 1);
		errbuf[errlen - 1] = 0;
		return NULL;
	}
	fn_GetFunctionList gfl = (fn_GetFunctionList)dlsym(h, "C_GetFunctionList");
	if (gfl == NULL) {
		strncpy(errbuf, "C_GetFunctionList symbol not found", errlen - 1);
		errbuf[errlen - 1] = 0;
		dlclose(h);
		return NULL;
	}
	if (gfl(out) != 0 || *out == NULL) {
		strncpy(errbuf, "C_GetFunctionList failed", errlen - 1);
		errbuf[errlen - 1] = 0;
		dlclose(h);
		return NULL;
	}
	return h;
}

static void p11_unload(void* h) { if (h) dlclose(h); }

static CK_RV p11_initialize(CK_FUNCTION_LIST* f) {
	CK_C_INITIALIZE_ARGS args;
	memset(&args, 0, sizeof(args));
	args.flags = CKF_OS_LOCKING_OK;
	return ((fn_Initialize)f->fns[FN_Initialize])(&args);
}
static CK_RV p11_finalize(CK_FUNCTION_LIST* f) { return ((fn_Finalize)f->fns[FN_Finalize])(NULL); }
static CK_RV p11_get_info(CK_FUNCTION_LIST* f, CK_INFO* info) { return ((fn_GetInfo)f->fns[FN_GetInfo])(info); }
static CK_RV p11_get_slot_list(CK_FUNCTION_LIST* f, CK_SLOT_ID* slots, CK_ULONG* n) {
	return ((fn_GetSlotList)f->fns[FN_GetSlotList])(1, slots, n);
}
static CK_RV p11_get_token_info(CK_FUNCTION_LIST* f, CK_SLOT_ID slot, CK_TOKEN_INFO* ti) {
	return ((fn_GetTokenInfo)f->fns[FN_GetTokenInfo])(slot, ti);
}
static CK_RV p11_get_mechanisms(CK_FUNCTION_LIST* f, CK_SLOT_ID slot, CK_MECHANISM_TYPE* out, CK_ULONG* n) {
	return ((fn_GetMechanismList)f->fns[FN_GetMechanismList])(slot, out, n);
}
static CK_RV p11_open_session(CK_FUNCTION_LIST* f, CK_SLOT_ID slot, CK_SESSION_HANDLE* s) {
	return ((fn_OpenSession)f->fns[FN_OpenSession])(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, s);
}
static CK_RV p11_close_session(CK_FUNCTION_LIST* f, CK_SESSION_HANDLE s) {
	return ((fn_CloseSession)f->fns[FN_CloseSession])(s);
}
static CK_RV p11_login_user(CK_FUNCTION_LIST* f, CK_SESSION_HANDLE s, CK_BYTE* pin, CK_ULONG len) {
	return ((fn_Login)f->fns[FN_Login])(s, 1, pin, len);
}
static CK_RV p11_destroy(CK_FUNCTION_LIST* f, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o) {
	return ((fn_DestroyObject)f->fns[FN_DestroyObject])(s, o);
}
static CK_RV p11_get_attr(CK_FUNCTION_LIST* f, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o,
                          CK_ATTRIBUTE_TYPE t, CK_BYTE* buf, CK_ULONG* len) {
	CK_ATTRIBUTE a;
	a.type = t; a.pValue = buf; a.ulValueLen = *len;
	CK_RV rv = ((fn_GetAttributeValue)f->fns[FN_GetAttributeValue])(s, o, &a, 1);
	*len = a.ulValueLen;
	return rv;
}

// p11_find returns up to max handles of objects with the given class and CKA_ID.
static CK_RV p11_find(CK_FUNCTION_LIST* f, CK_SESSION_HANDLE s, CK_ULONG cls,
                      CK_BYTE* id, CK_ULONG idLen, CK_OBJECT_HANDLE* out, CK_ULONG max, CK_ULONG* count) {
	CK_ATTRIBUTE tpl[2];
	tpl[0].type = 0x0UL;   tpl[0].pValue = &cls; tpl[0].ulValueLen = sizeof(cls); // CKA_CLASS
	tpl[1].type = 0x102UL; tpl[1].pValue = id;   tpl[1].ulValueLen = idLen;       // CKA_ID
	CK_RV rv = ((fn_FindObjectsInit)f->fns[FN_FindObjectsInit])(s, tpl, 2);
	if (rv != 0) return rv;
	rv = ((fn_FindObjects)f->fns[FN_FindObjects])(s, out, max, count);
	CK_RV rv2 = ((fn_FindObjectsFinal)f->fns[FN_FindObjectsFinal])(s);
	return rv != 0 ? rv : rv2;
}

// p11_generate_mldsa creates a persistent ML-DSA key pair. The private key is
// sensitive, non-extractable, private, and sign-only; the public key is verify-only.
static CK_RV p11_generate_mldsa(CK_FUNCTION_LIST* f, CK_SESSION_HANDLE s, CK_ULONG paramSet,
                                CK_BYTE* label, CK_ULONG labelLen, CK_BYTE* id, CK_ULONG idLen,
                                CK_OBJECT_HANDLE* pub, CK_OBJECT_HANDLE* priv) {
	CK_MECHANISM mech = { 0x1cUL, NULL, 0 }; // CKM_ML_DSA_KEY_PAIR_GEN
	CK_BBOOL t = 1, fls = 0;
	CK_ULONG pubClass = 2, privClass = 3, keyType = 0x4aUL; // CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKK_ML_DSA
	CK_ATTRIBUTE pubTpl[] = {
		{ 0x0UL,   &pubClass, sizeof(pubClass) },   // CKA_CLASS
		{ 0x100UL, &keyType,  sizeof(keyType) },    // CKA_KEY_TYPE
		{ 0x61dUL, &paramSet, sizeof(paramSet) },   // CKA_PARAMETER_SET
		{ 0x1UL,   &t,        sizeof(t) },          // CKA_TOKEN
		{ 0x2UL,   &fls,      sizeof(fls) },        // CKA_PRIVATE
		{ 0x10aUL, &t,        sizeof(t) },          // CKA_VERIFY
		{ 0x3UL,   label,     labelLen },           // CKA_LABEL
		{ 0x102UL, id,        idLen },              // CKA_ID
	};
	CK_ATTRIBUTE privTpl[] = {
		{ 0x0UL,   &privClass, sizeof(privClass) }, // CKA_CLASS
		{ 0x100UL, &keyType,   sizeof(keyType) },   // CKA_KEY_TYPE
		{ 0x1UL,   &t,         sizeof(t) },         // CKA_TOKEN
		{ 0x2UL,   &t,         sizeof(t) },         // CKA_PRIVATE
		{ 0x103UL, &t,         sizeof(t) },         // CKA_SENSITIVE
		{ 0x162UL, &fls,       sizeof(fls) },       // CKA_EXTRACTABLE
		{ 0x108UL, &t,         sizeof(t) },         // CKA_SIGN
		{ 0x3UL,   label,      labelLen },          // CKA_LABEL
		{ 0x102UL, id,         idLen },             // CKA_ID
	};
	return ((fn_GenerateKeyPair)f->fns[FN_GenerateKeyPair])(s, &mech,
		pubTpl, sizeof(pubTpl) / sizeof(pubTpl[0]), privTpl, sizeof(privTpl) / sizeof(privTpl[0]), pub, priv);
}

// p11_sign_mldsa performs a single-part pure ML-DSA signature. When ctxLen > 0
// the FIPS 204 context string is passed via CK_SIGN_ADDITIONAL_CONTEXT.
static CK_RV p11_sign_mldsa(CK_FUNCTION_LIST* f, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE key,
                            CK_BYTE* ctx, CK_ULONG ctxLen, CK_BYTE* data, CK_ULONG dataLen,
                            CK_BYTE* sig, CK_ULONG* sigLen) {
	CK_SIGN_ADDITIONAL_CONTEXT param;
	CK_MECHANISM mech = { 0x1dUL, NULL, 0 }; // CKM_ML_DSA
	if (ctxLen > 0) {
		param.hedgeVariant = 0; // CKH_HEDGE_PREFERRED
		param.pContext = ctx;
		param.ulContextLen = ctxLen;
		mech.pParameter = &param;
		mech.ulParameterLen = sizeof(param);
	}
	CK_RV rv = ((fn_SignInit)f->fns[FN_SignInit])(s, &mech, key);
	if (rv != 0) return rv;
	return ((fn_Sign)f->fns[FN_Sign])(s, data, dataLen, sig, sigLen);
}
*/
import "C"

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"unsafe"
)

// library is a process-wide loaded and C_Initialize'd PKCS#11 module.
// PKCS#11 allows C_Initialize once per process, so modules are shared and
// reference counted by path.
type library struct {
	handle unsafe.Pointer
	fl     *C.CK_FUNCTION_LIST
	refs   int
	info   C.CK_INFO
}

var (
	libMu sync.Mutex
	libs  = map[string]*library{}
)

func acquireLibrary(path string) (*library, error) {
	libMu.Lock()
	defer libMu.Unlock()
	if lib, ok := libs[path]; ok {
		lib.refs++
		return lib, nil
	}
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	var errbuf [256]C.char
	var fl *C.CK_FUNCTION_LIST
	h := C.p11_load(cpath, &fl, &errbuf[0], C.size_t(len(errbuf)))
	if h == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, C.GoString(&errbuf[0]))
	}
	if rv := uint(C.p11_initialize(fl)); rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED {
		C.p11_unload(h)
		return nil, &Error{Func: "C_Initialize", RV: rv}
	}
	lib := &library{handle: h, fl: fl, refs: 1}
	if rv := uint(C.p11_get_info(fl, &lib.info)); rv != CKR_OK {
		_ = C.p11_finalize(fl)
		C.p11_unload(h)
		return nil, &Error{Func: "C_GetInfo", RV: rv}
	}
	libs[path] = lib
	return lib, nil
}

func releaseLibrary(path string) {
	libMu.Lock()
	defer libMu.Unlock()
	lib, ok := libs[path]
	if !ok {
		return
	}
	lib.refs--
	if lib.refs > 0 {
		return
	}
	_ = C.p11_finalize(lib.fl)
	C.p11_unload(lib.handle)
	delete(libs, path)
}

// Module is an open, logged-in connection to one token with a session pool.
type Module struct {
	path     string
	lib      *library
	slot     C.CK_SLOT_ID
	info     TokenInfo
	sessions chan C.CK_SESSION_HANDLE
	all      []C.CK_SESSION_HANDLE
	closeMu  sync.Mutex
	closed   bool
}

// Open loads cfg.ModulePath, selects the token, opens a session pool, and
// logs in as CKU_USER. cfg.PIN is zeroed before Open returns.
func Open(cfg Config) (*Module, error) {
	defer zero(cfg.PIN)
	if strings.TrimSpace(cfg.ModulePath) == "" {
		return nil, fmt.Errorf("%w: module path is empty", ErrUnavailable)
	}
	lib, err := acquireLibrary(cfg.ModulePath)
	if err != nil {
		return nil, err
	}
	m := &Module{path: cfg.ModulePath, lib: lib}
	if err := m.selectSlot(cfg); err != nil {
		releaseLibrary(cfg.ModulePath)
		return nil, err
	}
	n := cfg.Sessions
	if n <= 0 {
		n = 4
	}
	m.sessions = make(chan C.CK_SESSION_HANDLE, n)
	for i := 0; i < n; i++ {
		var s C.CK_SESSION_HANDLE
		if rv := uint(C.p11_open_session(lib.fl, m.slot, &s)); rv != CKR_OK {
			_ = m.Close()
			return nil, &Error{Func: "C_OpenSession", RV: rv}
		}
		m.all = append(m.all, s)
		m.sessions <- s
	}
	if len(cfg.PIN) > 0 {
		pin := C.CBytes(cfg.PIN)
		rv := uint(C.p11_login_user(lib.fl, m.all[0], (*C.CK_BYTE)(pin), C.CK_ULONG(len(cfg.PIN))))
		C.memset(pin, 0, C.size_t(len(cfg.PIN)))
		C.free(pin)
		if rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN {
			_ = m.Close()
			return nil, &Error{Func: "C_Login", RV: rv}
		}
	}
	return m, nil
}

func (m *Module) selectSlot(cfg Config) error {
	fl := m.lib.fl
	var n C.CK_ULONG
	if rv := uint(C.p11_get_slot_list(fl, nil, &n)); rv != CKR_OK {
		return &Error{Func: "C_GetSlotList", RV: rv}
	}
	if n == 0 {
		return fmt.Errorf("%w: no slots with a present token", ErrUnavailable)
	}
	slots := make([]C.CK_SLOT_ID, int(n))
	if rv := uint(C.p11_get_slot_list(fl, &slots[0], &n)); rv != CKR_OK {
		return &Error{Func: "C_GetSlotList", RV: rv}
	}
	slots = slots[:int(n)]
	for _, slot := range slots {
		var ti C.CK_TOKEN_INFO
		if rv := uint(C.p11_get_token_info(fl, slot, &ti)); rv != CKR_OK {
			continue
		}
		label := trimPadded(C.GoBytes(unsafe.Pointer(&ti.label[0]), 32))
		match := false
		switch {
		case cfg.TokenLabel != "":
			match = label == cfg.TokenLabel
		case cfg.SlotID >= 0:
			match = uint(slot) == uint(cfg.SlotID)
		default:
			return fmt.Errorf("%w: a token label or slot id must be configured", ErrUnavailable)
		}
		if !match {
			continue
		}
		if uint(ti.flags)&CKF_TOKEN_INITIALIZED == 0 {
			return fmt.Errorf("%w: token %q is not initialized", ErrUnavailable, label)
		}
		m.slot = slot
		m.info = TokenInfo{
			Label:          label,
			Manufacturer:   trimPadded(C.GoBytes(unsafe.Pointer(&ti.manufacturerID[0]), 32)),
			Model:          trimPadded(C.GoBytes(unsafe.Pointer(&ti.model[0]), 16)),
			SerialNumber:   trimPadded(C.GoBytes(unsafe.Pointer(&ti.serialNumber[0]), 16)),
			SlotID:         uint(slot),
			CryptokiMajor:  int(m.lib.info.cryptokiVersion.major),
			CryptokiMinor:  int(m.lib.info.cryptokiVersion.minor),
			LibraryVersion: fmt.Sprintf("%d.%d", int(m.lib.info.libraryVersion.major), int(m.lib.info.libraryVersion.minor)),
		}
		return nil
	}
	if cfg.TokenLabel != "" {
		return fmt.Errorf("%w: no token labelled %q", ErrUnavailable, cfg.TokenLabel)
	}
	return fmt.Errorf("%w: slot %d has no token", ErrUnavailable, cfg.SlotID)
}

func trimPadded(b []byte) string {
	return strings.TrimRight(string(bytes.TrimRight(b, "\x00")), " ")
}

// Info returns non-secret token details.
func (m *Module) Info() TokenInfo { return m.info }

// Close logs out (implicitly, by closing every session) and releases the module.
func (m *Module) Close() error {
	m.closeMu.Lock()
	defer m.closeMu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	for _, s := range m.all {
		_ = C.p11_close_session(m.lib.fl, s)
	}
	releaseLibrary(m.path)
	return nil
}

func (m *Module) acquire() (C.CK_SESSION_HANDLE, error) {
	m.closeMu.Lock()
	closed := m.closed
	m.closeMu.Unlock()
	if closed {
		return 0, fmt.Errorf("%w: module closed", ErrUnavailable)
	}
	return <-m.sessions, nil
}

func (m *Module) release(s C.CK_SESSION_HANDLE) { m.sessions <- s }

// Mechanisms lists the token's supported mechanism types.
func (m *Module) Mechanisms() ([]uint, error) {
	var n C.CK_ULONG
	if rv := uint(C.p11_get_mechanisms(m.lib.fl, m.slot, nil, &n)); rv != CKR_OK {
		return nil, &Error{Func: "C_GetMechanismList", RV: rv}
	}
	if n == 0 {
		return nil, nil
	}
	mechs := make([]C.CK_MECHANISM_TYPE, int(n))
	if rv := uint(C.p11_get_mechanisms(m.lib.fl, m.slot, &mechs[0], &n)); rv != CKR_OK {
		return nil, &Error{Func: "C_GetMechanismList", RV: rv}
	}
	out := make([]uint, int(n))
	for i := range out {
		out[i] = uint(mechs[i])
	}
	return out, nil
}

// GenerateMLDSAKeyPair creates a persistent, non-extractable ML-DSA key pair.
func (m *Module) GenerateMLDSAKeyPair(paramSet uint, label string, id []byte) (ObjectHandle, ObjectHandle, error) {
	if len(id) == 0 || label == "" {
		return 0, 0, fmt.Errorf("pkcs11: key label and id are required")
	}
	s, err := m.acquire()
	if err != nil {
		return 0, 0, err
	}
	defer m.release(s)
	cLabel := C.CBytes([]byte(label))
	defer C.free(cLabel)
	cID := C.CBytes(id)
	defer C.free(cID)
	var pub, priv C.CK_OBJECT_HANDLE
	rv := uint(C.p11_generate_mldsa(m.lib.fl, s, C.CK_ULONG(paramSet),
		(*C.CK_BYTE)(cLabel), C.CK_ULONG(len(label)), (*C.CK_BYTE)(cID), C.CK_ULONG(len(id)), &pub, &priv))
	if rv != CKR_OK {
		return 0, 0, &Error{Func: "C_GenerateKeyPair", RV: rv}
	}
	return ObjectHandle(pub), ObjectHandle(priv), nil
}

// FindObject returns the single object of class with CKA_ID == id.
func (m *Module) FindObject(class uint, id []byte) (ObjectHandle, error) {
	if len(id) == 0 {
		return 0, fmt.Errorf("pkcs11: object id is required")
	}
	s, err := m.acquire()
	if err != nil {
		return 0, err
	}
	defer m.release(s)
	cID := C.CBytes(id)
	defer C.free(cID)
	var out [2]C.CK_OBJECT_HANDLE
	var count C.CK_ULONG
	if rv := uint(C.p11_find(m.lib.fl, s, C.CK_ULONG(class), (*C.CK_BYTE)(cID), C.CK_ULONG(len(id)), &out[0], 2, &count)); rv != CKR_OK {
		return 0, &Error{Func: "C_FindObjects", RV: rv}
	}
	switch count {
	case 0:
		return 0, ErrObjectNotFound
	case 1:
		return ObjectHandle(out[0]), nil
	default:
		return 0, ErrAmbiguousObject
	}
}

// Attribute reads one attribute value of h.
func (m *Module) Attribute(h ObjectHandle, attr uint) ([]byte, error) {
	s, err := m.acquire()
	if err != nil {
		return nil, err
	}
	defer m.release(s)
	var n C.CK_ULONG
	if rv := uint(C.p11_get_attr(m.lib.fl, s, C.CK_OBJECT_HANDLE(h), C.CK_ATTRIBUTE_TYPE(attr), nil, &n)); rv != CKR_OK {
		return nil, &Error{Func: "C_GetAttributeValue", RV: rv}
	}
	if n == 0 {
		return []byte{}, nil
	}
	buf := C.malloc(C.size_t(n))
	defer C.free(buf)
	if rv := uint(C.p11_get_attr(m.lib.fl, s, C.CK_OBJECT_HANDLE(h), C.CK_ATTRIBUTE_TYPE(attr), (*C.CK_BYTE)(buf), &n)); rv != CKR_OK {
		return nil, &Error{Func: "C_GetAttributeValue", RV: rv}
	}
	return C.GoBytes(buf, C.int(n)), nil
}

// Sign produces a pure ML-DSA signature over msg with optional FIPS 204 context.
func (m *Module) Sign(key ObjectHandle, context, msg []byte, maxSigLen int) ([]byte, error) {
	if maxSigLen <= 0 {
		return nil, fmt.Errorf("pkcs11: invalid signature length")
	}
	s, err := m.acquire()
	if err != nil {
		return nil, err
	}
	defer m.release(s)
	var cCtx unsafe.Pointer
	if len(context) > 0 {
		cCtx = C.CBytes(context)
		defer C.free(cCtx)
	}
	var cMsg unsafe.Pointer
	if len(msg) > 0 {
		cMsg = C.CBytes(msg)
	} else {
		cMsg = C.malloc(1)
	}
	defer C.free(cMsg)
	sig := C.malloc(C.size_t(maxSigLen))
	defer C.free(sig)
	sigLen := C.CK_ULONG(maxSigLen)
	rv := uint(C.p11_sign_mldsa(m.lib.fl, s, C.CK_OBJECT_HANDLE(key), (*C.CK_BYTE)(cCtx), C.CK_ULONG(len(context)),
		(*C.CK_BYTE)(cMsg), C.CK_ULONG(len(msg)), (*C.CK_BYTE)(sig), &sigLen))
	if rv != CKR_OK {
		return nil, &Error{Func: "C_Sign", RV: rv}
	}
	return C.GoBytes(sig, C.int(sigLen)), nil
}

// Destroy deletes a token object (used to roll back a half-created key pair).
func (m *Module) Destroy(h ObjectHandle) error {
	s, err := m.acquire()
	if err != nil {
		return err
	}
	defer m.release(s)
	if rv := uint(C.p11_destroy(m.lib.fl, s, C.CK_OBJECT_HANDLE(h))); rv != CKR_OK {
		return &Error{Func: "C_DestroyObject", RV: rv}
	}
	return nil
}

// Available reports whether this build can load PKCS#11 modules.
func Available() bool { return true }
