// Command pqc-pki is the IntelliDiode PQC-PKI command-line interface.
//
// This default binary links only the Go standard library. Production builds
// that need a SQL serial/revocation database link a database/sql driver in a
// separate main package (see deploy/pqc-pki-postgres) and call cli.Run.
package main

import (
	"os"

	"pqcpki/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
