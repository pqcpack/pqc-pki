// Command pqc-pki-postgres is the production build of pqc-pki: identical
// commands, plus the pgx PostgreSQL driver for the shared SQL ledger
// (PQC_PKI_DB_DRIVER=pgx, PQC_PKI_DB_DSN_FILE=/path/to/dsn). It must be built
// with CGO_ENABLED=1 so the PKCS#11 HSM backend is available.
package main

import (
	"os"

	_ "github.com/jackc/pgx/v5/stdlib"

	"pqcpki/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
