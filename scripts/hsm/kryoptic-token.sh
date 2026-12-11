#!/usr/bin/env bash
# Creates a throw-away kryoptic PKCS#11 v3.2 software token for HSM-path
# testing (kryoptic >= 1.5 implements CKM_ML_DSA_KEY_PAIR_GEN / CKM_ML_DSA).
#
# This is a SOFTWARE token: it exercises the exact PKCS#11 code path a
# hardware HSM uses, but it is NOT a FIPS 140-3 Level 3 boundary and must
# never hold production CA keys.
#
# Usage: source scripts/hsm/kryoptic-token.sh [token-dir]
set -euo pipefail
TOKEN_DIR="${1:-${TMPDIR:-/tmp}/pqcpki-kryoptic}"
mkdir -p "$TOKEN_DIR"
chmod 700 "$TOKEN_DIR"
cat > "$TOKEN_DIR/kryoptic.conf" <<CONF
[[slots]]
slot = 0
dbtype = "sqlite"
dbargs = "$TOKEN_DIR/token.sql"
CONF
export KRYOPTIC_CONF="$TOKEN_DIR/kryoptic.conf"
export PQC_PKI_HSM_MODULE="${PQC_PKI_HSM_MODULE:-/usr/lib64/pkcs11/libkryoptic_pkcs11.so}"
export PQC_PKI_HSM_TOKEN="${PQC_PKI_HSM_TOKEN:-pqcpki-test}"
SO_PIN="${PQC_PKI_TEST_SO_PIN:-so-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')}"
USER_PIN="${PQC_PKI_TEST_USER_PIN:-user-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')}"
if [ ! -s "$TOKEN_DIR/token.sql" ]; then
  pkcs11-tool --module "$PQC_PKI_HSM_MODULE" --init-token --label "$PQC_PKI_HSM_TOKEN" --so-pin "$SO_PIN" >/dev/null
  pkcs11-tool --module "$PQC_PKI_HSM_MODULE" --token-label "$PQC_PKI_HSM_TOKEN" --login --login-type so \
    --so-pin "$SO_PIN" --init-pin --pin "$USER_PIN" >/dev/null
  umask 077
  printf '%s' "$USER_PIN" > "$TOKEN_DIR/user.pin"
fi
export PQC_PKI_HSM_PIN_FILE="$TOKEN_DIR/user.pin"
export PQC_PKI_TEST_PKCS11_MODULE="$PQC_PKI_HSM_MODULE"
export PQC_PKI_TEST_PKCS11_TOKEN="$PQC_PKI_HSM_TOKEN"
export PQC_PKI_TEST_PKCS11_PIN="$(cat "$TOKEN_DIR/user.pin")"
