// Package filesystem provides safe, atomic file operations, permission checks,
// and path-traversal protections for IntelliDiode PQC-PKI storage backends.
package filesystem

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	pkierrors "pqcpki/internal/errors"
)

const (
	// PrivateDirPerm restricts private directories to owner access only.
	PrivateDirPerm os.FileMode = 0o700
	// PrivateFilePerm restricts private keys and audit logs to owner read/write.
	PrivateFilePerm os.FileMode = 0o600
	// PublicDirPerm allows owner write and read/traverse for public artifacts.
	PublicDirPerm os.FileMode = 0o755
	// PublicFilePerm allows owner write and read-only access for public artifacts.
	PublicFilePerm os.FileMode = 0o644

	// MaxKeyFileBytes caps key/metadata file reads to prevent excessive memory allocation.
	MaxKeyFileBytes int64 = 1 << 20 // 1 MiB
)

// ValidateIdentifier ensures an identifier (such as a key ID) cannot trigger
// path traversal, hidden files, or invalid filesystem paths.
func ValidateIdentifier(id string) error {
	if id == "" {
		return pkierrors.Wrap("validate_id", pkierrors.ErrInvalidKeyID, "identifier must not be empty")
	}
	if len(id) > 128 {
		return pkierrors.Wrap("validate_id", pkierrors.ErrInvalidKeyID, "identifier exceeds 128 characters")
	}
	if strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return pkierrors.Wrap("validate_id", pkierrors.ErrPathTraversal, "identifier contains disallowed path characters")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isAllowedPunct := c == '-' || c == '_' || c == '.'
		if i == 0 && !isAlphaNum {
			return pkierrors.Wrap("validate_id", pkierrors.ErrInvalidKeyID, "identifier must begin with an ASCII letter or digit")
		}
		if !isAlphaNum && !isAllowedPunct {
			return pkierrors.Wrap("validate_id", pkierrors.ErrInvalidKeyID, fmt.Sprintf("disallowed character %q in identifier", c))
		}
	}
	return nil
}

// SanitizeIdentifier converts an arbitrary label (such as a CN or SAN) into a
// valid PKI identifier satisfying ValidateIdentifier, falling back when empty.
func SanitizeIdentifier(raw, fallback string, maxLen int) string {
	if fallback == "" {
		fallback = "item"
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlphaNum || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else if c == ':' || c == '/' || c == ' ' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-_")
	for strings.Contains(out, "..") {
		out = strings.ReplaceAll(out, "..", ".")
	}
	out = strings.Trim(out, ".-_")
	if maxLen > 0 && len(out) > maxLen {
		out = strings.TrimRight(out[:maxLen], ".-_")
	}
	if out == "" {
		return fallback
	}
	return out
}

// ResolveSafePath resolves a path inside baseDir and verifies it stays strictly
// within baseDir without symlink or path traversal escapes.
func ResolveSafePath(baseDir string, elements ...string) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return "", pkierrors.Wrap("resolve_path", pkierrors.ErrInvalidInput, "base directory is empty")
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", pkierrors.Wrap("resolve_path", err, "failed to resolve base directory")
	}

	parts := make([]string, 0, len(elements)+1)
	parts = append(parts, absBase)
	for _, el := range elements {
		if el == "" || el == "." || el == ".." || strings.Contains(el, "..") || strings.ContainsAny(el, `/\`) {
			return "", pkierrors.Wrap("resolve_path", pkierrors.ErrPathTraversal, "unsafe path element")
		}
		if strings.ContainsRune(el, '\x00') {
			return "", pkierrors.Wrap("resolve_path", pkierrors.ErrPathTraversal, "null byte in path")
		}
		parts = append(parts, el)
	}

	target := filepath.Clean(filepath.Join(parts...))
	rel, err := filepath.Rel(absBase, target)
	if err != nil {
		return "", pkierrors.Wrap("resolve_path", pkierrors.ErrPathTraversal, "failed to compute relative path")
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", pkierrors.Wrap("resolve_path", pkierrors.ErrPathTraversal, "resolved path escapes base directory")
	}

	if err := rejectSymlinksInExistingAncestors(absBase, target); err != nil {
		return "", err
	}
	return target, nil
}

func rejectSymlinksInExistingAncestors(absBase, target string) error {
	rel, err := filepath.Rel(absBase, target)
	if err != nil {
		return pkierrors.Wrap("check_symlink", pkierrors.ErrPathTraversal, "invalid path relationship")
	}
	if err := checkSingleNotSymlink(absBase); err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	cur := absBase
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if err := checkSingleNotSymlink(cur); err != nil {
			return err
		}
	}
	return nil
}

func checkSingleNotSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return pkierrors.Wrap("lstat", err, "failed to inspect path")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return pkierrors.Wrap("check_symlink", pkierrors.ErrPathTraversal, "symlinks are not permitted in PKI storage paths")
	}
	return nil
}

// EnsureDir creates a directory hierarchy and verifies its permissions when private.
func EnsureDir(dir string, perm os.FileMode, enforcePrivate bool) error {
	if err := os.MkdirAll(dir, perm); err != nil {
		return pkierrors.Wrap("ensure_dir", err, "failed to create directory")
	}
	if enforcePrivate {
		return CheckPrivateDirPermissions(dir)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return pkierrors.Wrap("ensure_dir", err, "failed to stat directory")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return pkierrors.Wrap("ensure_dir", pkierrors.ErrPathTraversal, "expected non-symlink directory")
	}
	return nil
}

// CheckPrivateDirPermissions validates that a private directory exists, is not
// a symlink, and grants no group or other permissions on POSIX platforms.
func CheckPrivateDirPermissions(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return pkierrors.Wrap("check_dir_perm", err, "failed to inspect private directory")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return pkierrors.Wrap("check_dir_perm", pkierrors.ErrPathTraversal, "private directory must not be a symlink")
	}
	if !info.IsDir() {
		return pkierrors.Wrap("check_dir_perm", pkierrors.ErrInvalidInput, "path is not a directory")
	}
	if runtime.GOOS != "windows" && (info.Mode().Perm()&0o077) != 0 {
		return pkierrors.Wrap("check_dir_perm", pkierrors.ErrInsecurePermissions, fmt.Sprintf("private directory mode %04o must not grant group/world permissions", info.Mode().Perm()))
	}
	return nil
}

// CheckPrivateFilePermissions validates that a private key file exists, is a
// regular non-symlink file, and grants no group or other permissions on POSIX.
func CheckPrivateFilePermissions(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return pkierrors.Wrap("check_file_perm", err, "failed to inspect private file")
	}
	return checkPrivateFileInfo(info)
}

// CheckPrivateOpenedFile verifies that path is not a symlink and matches the open
// regular file f, and enforces owner-only permissions on f's descriptor.
func CheckPrivateOpenedFile(path string, f *os.File) error {
	if f == nil {
		return pkierrors.Wrap("check_file_perm", pkierrors.ErrInvalidInput, "file handle must not be nil")
	}
	lInfo, err := os.Lstat(path)
	if err != nil {
		return pkierrors.Wrap("check_file_perm", err, "failed to inspect private file")
	}
	if err := checkPrivateFileInfo(lInfo); err != nil {
		return err
	}
	fInfo, err := f.Stat()
	if err != nil {
		return pkierrors.Wrap("check_file_perm", err, "failed to stat open private file")
	}
	if !os.SameFile(lInfo, fInfo) {
		return pkierrors.Wrap("check_file_perm", pkierrors.ErrPathTraversal, "file changed or became symlink during open")
	}
	return checkPrivateFileInfo(fInfo)
}

func checkPrivateFileInfo(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return pkierrors.Wrap("check_file_perm", pkierrors.ErrPathTraversal, "private file must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return pkierrors.Wrap("check_file_perm", pkierrors.ErrInvalidInput, "private path is not a regular file")
	}
	if runtime.GOOS != "windows" && (info.Mode().Perm()&0o077) != 0 {
		return pkierrors.Wrap("check_file_perm", pkierrors.ErrInsecurePermissions, fmt.Sprintf("private file mode %04o must not grant group/world permissions", info.Mode().Perm()))
	}
	return nil
}

// OpenRegularFile verifies path is a non-symlink regular file, opens it, and
// confirms the opened descriptor matches the lstat target (mitigating TOCTOU).
func OpenRegularFile(path string) (*os.File, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, pkierrors.Wrap("open_file", pkierrors.ErrPathTraversal, "symlinks are not permitted")
	}
	if !info.Mode().IsRegular() {
		return nil, nil, pkierrors.Wrap("open_file", pkierrors.ErrInvalidInput, "target is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	fInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		_ = f.Close()
		return nil, nil, pkierrors.Wrap("open_file", pkierrors.ErrPathTraversal, "file changed or became symlink during open")
	}
	return f, fInfo, nil
}

// ReadRegularFile reads a regular non-symlink file up to maxBytes.
func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, info, err := OpenRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	limit := maxBytes
	if limit <= 0 {
		limit = MaxKeyFileBytes
	}
	if info.Size() > limit {
		return nil, pkierrors.Wrap("read_file", pkierrors.ErrInvalidInput, "file exceeds maximum allowed size")
	}

	var buf bytes.Buffer
	if info.Size() > 0 {
		buf.Grow(int(info.Size()) + 1)
	}
	if _, err := buf.ReadFrom(io.LimitReader(f, limit+1)); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > limit {
		return nil, pkierrors.Wrap("read_file", pkierrors.ErrInvalidInput, "file exceeds maximum allowed size")
	}
	return buf.Bytes(), nil
}

// WriteFileAtomic writes data to a temporary file in the target directory,
// sets permissions, fsyncs, and atomically publishes it at path.
// When overwrite is false, existing files are never overwritten.
func WriteFileAtomic(path string, data []byte, perm os.FileMode, overwrite bool) error {
	if err := checkSingleNotSymlink(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	if !overwrite {
		if _, err := os.Lstat(path); err == nil {
			return os.ErrExist
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if !overwrite {
		if err := os.Link(tmpName, path); err != nil {
			return err
		}
		_ = os.Remove(tmpName)
		cleanup = false
		return syncDir(dir)
	}

	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer d.Close()
	_ = d.Sync()
	return nil
}
