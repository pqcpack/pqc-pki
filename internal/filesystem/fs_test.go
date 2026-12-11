package filesystem_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

func TestValidateIdentifier(t *testing.T) {
	valid := []string{"root-ca-key", "api.intellidiode.local", "key_01", "A"}
	for _, id := range valid {
		if err := filesystem.ValidateIdentifier(id); err != nil {
			t.Fatalf("expected valid identifier %q, got error: %v", id, err)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"../evil",
		`..\evil`,
		"dir/key",
		`dir\key`,
		".hidden",
		"-leading-dash",
		"has space",
		"bad$char",
		strings.Repeat("a", 129),
	}
	for _, id := range invalid {
		if err := filesystem.ValidateIdentifier(id); err == nil {
			t.Fatalf("expected error for invalid identifier %q", id)
		}
	}
}

func TestResolveSafePathRejectsTraversalAndSymlinks(t *testing.T) {
	base := t.TempDir()

	p, err := filesystem.ResolveSafePath(base, "private", "root-ca.key.pem")
	if err != nil {
		t.Fatalf("unexpected error for safe path: %v", err)
	}
	if !strings.HasPrefix(p, base) {
		t.Fatalf("expected path %q inside %q", p, base)
	}

	traversalCases := [][]string{
		{".."},
		{"..", "etc", "passwd"},
		{"sub/../../evil"},
		{`sub\evil`},
		{".hidden\x00"},
	}
	for _, elements := range traversalCases {
		if _, err := filesystem.ResolveSafePath(base, elements...); !errors.Is(err, pkierrors.ErrPathTraversal) {
			t.Fatalf("expected ErrPathTraversal for %v, got %v", elements, err)
		}
	}

	outside := t.TempDir()
	symlinkPath := filepath.Join(base, "link")
	if err := os.Symlink(outside, symlinkPath); err != nil {
		t.Skipf("symlinks unsupported in test environment: %v", err)
	}
	if _, err := filesystem.ResolveSafePath(base, "link", "secret.key.pem"); !errors.Is(err, pkierrors.ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal for symlink ancestor, got %v", err)
	}
}

func TestWriteFileAtomicNoOverwriteAndPermissions(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "test.key.pem")

	if err := filesystem.WriteFileAtomic(target, []byte("first"), filesystem.PrivateFilePerm, false); err != nil {
		t.Fatalf("initial write failed: %v", err)
	}
	if err := filesystem.CheckPrivateFilePermissions(target); err != nil {
		t.Fatalf("expected 0600 file permissions to pass: %v", err)
	}

	// Non-overwrite write must refuse replacing an existing file.
	if err := filesystem.WriteFileAtomic(target, []byte("second"), filesystem.PrivateFilePerm, false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected os.ErrExist when overwrite=false, got %v", err)
	}

	// Overwrite=true atomically replaces content.
	if err := filesystem.WriteFileAtomic(target, []byte("replaced"), filesystem.PrivateFilePerm, true); err != nil {
		t.Fatalf("atomic overwrite failed: %v", err)
	}
	got, err := filesystem.ReadRegularFile(target, filesystem.MaxKeyFileBytes)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if string(got) != "replaced" {
		t.Fatalf("expected %q, got %q", "replaced", string(got))
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, 0o644); err != nil {
			t.Fatalf("chmod failed: %v", err)
		}
		if err := filesystem.CheckPrivateFilePermissions(target); !errors.Is(err, pkierrors.ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions for 0644 file, got %v", err)
		}
	}
}
