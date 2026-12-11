//go:build !cgo || !(linux || darwin || freebsd)

package pkcs11

import "fmt"

// Module is unavailable in builds without cgo; every method fails closed.
type Module struct{}

// Open always fails: this binary was built without cgo PKCS#11 support.
func Open(cfg Config) (*Module, error) {
	zero(cfg.PIN)
	return nil, fmt.Errorf("%w: binary built without cgo PKCS#11 support (rebuild with CGO_ENABLED=1)", ErrUnavailable)
}

// Available reports whether this build can load PKCS#11 modules.
func Available() bool { return false }

func (m *Module) Info() TokenInfo             { return TokenInfo{} }
func (m *Module) Close() error                { return nil }
func (m *Module) Mechanisms() ([]uint, error) { return nil, ErrUnavailable }
func (m *Module) GenerateMLDSAKeyPair(uint, string, []byte) (ObjectHandle, ObjectHandle, error) {
	return 0, 0, ErrUnavailable
}
func (m *Module) FindObject(uint, []byte) (ObjectHandle, error)          { return 0, ErrUnavailable }
func (m *Module) Attribute(ObjectHandle, uint) ([]byte, error)           { return nil, ErrUnavailable }
func (m *Module) Sign(ObjectHandle, []byte, []byte, int) ([]byte, error) { return nil, ErrUnavailable }
func (m *Module) Destroy(ObjectHandle) error                             { return ErrUnavailable }
