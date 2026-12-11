// Package sqlstore implements the shared, transactional PKI ledger on
// database/sql: serial-number allocations, revocations, CRL numbers and
// consumed approval nonces. Uniqueness is enforced by primary keys, so any
// number of CA processes on any number of hosts can share one database.
//
// The default pqc-pki binary links no SQL driver (standard library only).
// Production binaries register one, e.g. deploy/pqc-pki-postgres links pgx and
// uses driver name "pgx". Only the PostgreSQL dialect is supported and tested.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"pqcpki/internal/authz"
	"pqcpki/internal/certificate"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/revocation"
)

// SupportedDrivers lists database/sql driver names using the PostgreSQL dialect.
var SupportedDrivers = []string{"pgx", "postgres"}

// schema is applied idempotently by Migrate.
var schema = []string{
	`CREATE TABLE IF NOT EXISTS pqcpki_serials (
		issuer_id    TEXT        NOT NULL,
		serial_hex   TEXT        NOT NULL,
		profile_name TEXT        NOT NULL DEFAULT '',
		allocated_at TIMESTAMPTZ NOT NULL,
		PRIMARY KEY (issuer_id, serial_hex)
	)`,
	`CREATE TABLE IF NOT EXISTS pqcpki_revocations (
		issuer_id  TEXT        NOT NULL,
		serial_hex TEXT        NOT NULL,
		revoked_at TIMESTAMPTZ NOT NULL,
		reason     INTEGER     NOT NULL,
		revoked_by TEXT        NOT NULL DEFAULT '',
		PRIMARY KEY (issuer_id, serial_hex)
	)`,
	`CREATE TABLE IF NOT EXISTS pqcpki_crl_numbers (
		issuer_id   TEXT   PRIMARY KEY,
		last_number BIGINT NOT NULL CHECK (last_number > 0)
	)`,
	`CREATE TABLE IF NOT EXISTS pqcpki_used_approvals (
		nonce      TEXT        PRIMARY KEY,
		operator   TEXT        NOT NULL,
		action     TEXT        NOT NULL,
		expires_at TIMESTAMPTZ NOT NULL,
		used_at    TIMESTAMPTZ NOT NULL
	)`,
}

// DB is an open ledger database.
type DB struct {
	db     *sql.DB
	driver string
}

// Open connects with driver/dsn, verifies connectivity and applies the schema.
func Open(ctx context.Context, driver, dsn string) (*DB, error) {
	if !slices.Contains(SupportedDrivers, driver) {
		return nil, pkierrors.Wrap("open_ledger", pkierrors.ErrInvalidInput, fmt.Sprintf("unsupported SQL driver %q (supported: %s)", driver, strings.Join(SupportedDrivers, ", ")))
	}
	if !slices.Contains(sql.Drivers(), driver) {
		return nil, pkierrors.Wrap("open_ledger", pkierrors.ErrInvalidInput,
			fmt.Sprintf("SQL driver %q is not linked into this binary; build deploy/pqc-pki-postgres for production", driver))
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, pkierrors.Wrap("open_ledger", err, "failed to open ledger database")
	}
	db.SetMaxOpenConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, pkierrors.Wrap("open_ledger", err, "ledger database is unreachable")
	}
	out := &DB{db: db, driver: driver}
	if err := out.Migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return out, nil
}

// ReadDSNFile reads a DSN (which usually embeds a password) from a private file.
func ReadDSNFile(path string) (string, error) {
	if err := filesystem.CheckPrivateFilePermissions(path); err != nil {
		return "", err
	}
	data, err := filesystem.ReadRegularFile(path, 4096)
	if err != nil {
		return "", err
	}
	dsn := strings.TrimSpace(string(data))
	if dsn == "" {
		return "", pkierrors.Wrap("read_dsn", pkierrors.ErrInvalidInput, "DSN file is empty")
	}
	return dsn, nil
}

// Migrate applies the schema idempotently.
func (d *DB) Migrate(ctx context.Context) error {
	for _, stmt := range schema {
		if _, err := d.db.ExecContext(ctx, stmt); err != nil {
			return pkierrors.Wrap("migrate_ledger", err, "failed to apply ledger schema")
		}
	}
	return nil
}

// Close closes the connection pool.
func (d *DB) Close() error { return d.db.Close() }

// SQL exposes the underlying pool (tests, health checks).
func (d *DB) SQL() *sql.DB { return d.db }

// SerialStore returns a certificate.SerialStore on this database.
func (d *DB) SerialStore() certificate.SerialStore { return &serialStore{db: d.db} }

// RevocationStore returns a revocation.Store on this database.
func (d *DB) RevocationStore() revocation.Store { return &revocationStore{db: d.db} }

// NonceStore returns an authz.NonceStore on this database.
func (d *DB) NonceStore() authz.NonceStore { return &nonceStore{db: d.db} }

// ---- serials ----

type serialStore struct{ db *sql.DB }

func (s *serialStore) BackendName() string     { return "sql" }
func (s *serialStore) IsDevelopmentOnly() bool { return false }

func (s *serialStore) Reserve(ctx context.Context, a certificate.SerialAllocation) (bool, error) {
	if err := filesystem.ValidateIdentifier(a.IssuerID); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO pqcpki_serials (issuer_id, serial_hex, profile_name, allocated_at) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (issuer_id, serial_hex) DO NOTHING`,
		a.IssuerID, strings.ToLower(a.SerialHex), a.ProfileName, a.AllocatedAt.UTC())
	if err != nil {
		return false, pkierrors.Wrap("reserve_serial", err, "ledger insert failed")
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *serialStore) Has(ctx context.Context, issuerID, serialHex string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM pqcpki_serials WHERE issuer_id = $1 AND serial_hex = $2`, issuerID, strings.ToLower(serialHex)).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, pkierrors.Wrap("serial_lookup", err, "ledger query failed")
	}
	return true, nil
}

func (s *serialStore) List(ctx context.Context, issuerID string) ([]certificate.SerialAllocation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT serial_hex, profile_name, allocated_at FROM pqcpki_serials WHERE issuer_id = $1 ORDER BY allocated_at, serial_hex`, issuerID)
	if err != nil {
		return nil, pkierrors.Wrap("serial_list", err, "ledger query failed")
	}
	defer rows.Close()
	var out []certificate.SerialAllocation
	for rows.Next() {
		a := certificate.SerialAllocation{IssuerID: issuerID}
		if err := rows.Scan(&a.SerialHex, &a.ProfileName, &a.AllocatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---- revocations ----

type revocationStore struct{ db *sql.DB }

func (s *revocationStore) BackendName() string { return "sql" }

func (s *revocationStore) Revoke(ctx context.Context, e revocation.Entry) error {
	serial, err := revocation.NormalizeSerialHex(e.SerialHex)
	if err != nil {
		return err
	}
	if err := filesystem.ValidateIdentifier(e.IssuerID); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO pqcpki_revocations (issuer_id, serial_hex, revoked_at, reason, revoked_by) VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (issuer_id, serial_hex) DO NOTHING`,
		e.IssuerID, serial, e.RevokedAt.UTC().Truncate(time.Second), int(e.Reason), e.RevokedBy)
	if err != nil {
		return pkierrors.Wrap("revoke", err, "ledger insert failed")
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return pkierrors.Wrap("revoke", pkierrors.ErrAlreadyRevoked, serial)
	}
	return nil
}

func (s *revocationStore) Get(ctx context.Context, issuerID, serialHex string) (*revocation.Entry, error) {
	serial, err := revocation.NormalizeSerialHex(serialHex)
	if err != nil {
		return nil, err
	}
	e := revocation.Entry{IssuerID: issuerID, SerialHex: serial}
	var reason int
	err = s.db.QueryRowContext(ctx, `SELECT revoked_at, reason, revoked_by FROM pqcpki_revocations WHERE issuer_id = $1 AND serial_hex = $2`, issuerID, serial).
		Scan(&e.RevokedAt, &reason, &e.RevokedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, pkierrors.Wrap("revocation_lookup", err, "ledger query failed")
	}
	e.Reason = revocation.Reason(reason)
	e.RevokedAt = e.RevokedAt.UTC()
	return &e, nil
}

func (s *revocationStore) List(ctx context.Context, issuerID string) ([]revocation.Entry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT serial_hex, revoked_at, reason, revoked_by FROM pqcpki_revocations WHERE issuer_id = $1 ORDER BY revoked_at, serial_hex`, issuerID)
	if err != nil {
		return nil, pkierrors.Wrap("revocation_list", err, "ledger query failed")
	}
	defer rows.Close()
	var out []revocation.Entry
	for rows.Next() {
		e := revocation.Entry{IssuerID: issuerID}
		var reason int
		if err := rows.Scan(&e.SerialHex, &e.RevokedAt, &reason, &e.RevokedBy); err != nil {
			return nil, err
		}
		e.Reason = revocation.Reason(reason)
		e.RevokedAt = e.RevokedAt.UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *revocationStore) NextCRLNumber(ctx context.Context, issuerID string) (*big.Int, error) {
	var n int64
	err := s.db.QueryRowContext(ctx,
		`INSERT INTO pqcpki_crl_numbers (issuer_id, last_number) VALUES ($1, 1)
		 ON CONFLICT (issuer_id) DO UPDATE SET last_number = pqcpki_crl_numbers.last_number + 1
		 RETURNING last_number`, issuerID).Scan(&n)
	if err != nil {
		return nil, pkierrors.Wrap("crl_number", err, "ledger update failed")
	}
	return big.NewInt(n), nil
}

// ---- approval nonces ----

type nonceStore struct{ db *sql.DB }

func (s *nonceStore) Consume(ctx context.Context, entries []authz.UsedNonce) (err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return pkierrors.Wrap("consume_nonce", err, "ledger transaction failed")
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	for _, e := range entries {
		res, execErr := tx.ExecContext(ctx,
			`INSERT INTO pqcpki_used_approvals (nonce, operator, action, expires_at, used_at) VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (nonce) DO NOTHING`,
			e.Nonce, e.Operator, string(e.Action), e.ExpiresAt.UTC(), e.UsedAt.UTC())
		if execErr != nil {
			return pkierrors.Wrap("consume_nonce", execErr, "ledger insert failed")
		}
		n, raErr := res.RowsAffected()
		if raErr != nil {
			return raErr
		}
		if n == 0 {
			return authz.ErrReplay
		}
	}
	if err = tx.Commit(); err != nil {
		return pkierrors.Wrap("consume_nonce", err, "ledger commit failed")
	}
	return nil
}
