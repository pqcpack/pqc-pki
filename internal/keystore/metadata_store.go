package keystore

import (
	"encoding/json"
	"errors"
	"fmt"

	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

// readKeyMetadataFile loads and validates a KeyMetadata JSON record shared by
// every on-disk metadata layout (file provider and HSM provider).
func readKeyMetadataFile(metaPath, expectedID, expectedBackend string) (KeyMetadata, error) {
	data, err := filesystem.ReadRegularFile(metaPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		return KeyMetadata{}, mapReadErr("read_metadata", expectedID, err)
	}
	var meta KeyMetadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return KeyMetadata{}, pkierrors.Wrap("parse_metadata", errors.Join(pkierrors.ErrCorruptedKey, err), "invalid key metadata JSON")
	}
	if meta.KeyID != expectedID {
		return KeyMetadata{}, pkierrors.Wrap("validate_metadata", pkierrors.ErrCorruptedKey, fmt.Sprintf("metadata key_id %q does not match %q", meta.KeyID, expectedID))
	}
	if !meta.Algorithm.IsValid() {
		return KeyMetadata{}, pkierrors.Wrap("validate_metadata", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("invalid metadata algorithm %q", meta.Algorithm))
	}
	if meta.StorageBackend != expectedBackend {
		return KeyMetadata{}, pkierrors.Wrap("validate_metadata", pkierrors.ErrCorruptedKey, fmt.Sprintf("unexpected storage backend %q", meta.StorageBackend))
	}
	return meta, nil
}

// marshalKeyMetadata encodes meta as indented JSON with a trailing newline.
func marshalKeyMetadata(meta KeyMetadata) ([]byte, error) {
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, pkierrors.Wrap("marshal_metadata", err, "failed to marshal key metadata")
	}
	return append(data, '\n'), nil
}
