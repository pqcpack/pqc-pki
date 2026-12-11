#!/usr/bin/env bash
# Disaster-recovery drill: build a production-profile PKI (HSM token, Postgres
# ledger, S3 Object Lock audit sink), back it up, destroy it, restore it and
# prove continuity. Prints timings for the DR report.
#
# Prerequisites (host): docker; the pqcpki-hsmtest image; a Postgres container
# named by PQCPKI_DR_PG_CONTAINER (default pqcpki-test-pg) reachable on
# 127.0.0.1 with the DSN in $SECRETS/pg.dsn; an S3 Object Lock endpoint with
# credentials in $SECRETS/s3creds.
set -euo pipefail
cd "$(dirname "$0")/../.."
CACHE="${PQCPKI_CONTAINER_CACHE:?set PQCPKI_CONTAINER_CACHE}"
SECRETS="$CACHE/home/secrets"
PG="${PQCPKI_DR_PG_CONTAINER:-pqcpki-test-pg}"
S3="${PQCPKI_DR_S3_ENDPOINT:-http://127.0.0.1:59000}"
W="$CACHE/home/dr"; B="$CACHE/dr-backup"
now() { date +%s.%N; }
dt() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", b-a }'; }

[ ! -e "$W" ] || { echo "refusing: $W exists (previous drill); remove it first"; exit 1; }
{ read -r AK; read -r SK; } < "$SECRETS/s3creds"
BUCKET="pqcpki-dr-$(date +%s)"
curl -sf -X PUT -H 'x-amz-bucket-object-lock-enabled: true' --aws-sigv4 "aws:amz:us-east-1:s3" --user "$AK:$SK" "$S3/$BUCKET" >/dev/null
docker exec "$PG" psql -q -U pqcpki -d pqcpki -c 'DROP TABLE IF EXISTS pqcpki_serials, pqcpki_revocations, pqcpki_crl_numbers, pqcpki_used_approvals' >/dev/null

export PQCPKI_CONTAINER_CACHE="$CACHE"
export DOCKER_EXTRA_ARGS="--network host -e PQC_PKI_DB_DRIVER=pgx -e PQC_PKI_DB_DSN_FILE=/home/runner/secrets/pg.dsn -e PQC_PKI_AUDIT_SINK=s3://$BUCKET/dr-ca?endpoint=$S3&retention=1d&mode=COMPLIANCE -e PQC_PKI_AUDIT_S3_CREDENTIALS_FILE=/home/runner/secrets/s3creds"

echo "### Phase 1: build production state"
./scripts/hsm/run-in-container.sh 'scripts/dr/phase.sh setup'

echo; echo "### Phase 2: backup"
t=$(now)
mkdir -p "$B"; chmod 700 "$B"
tar -C "$W" -czf "$B/hsm-token.tgz" token
tar -C "$W" -czf "$B/pki-files.tgz" pki out
docker exec "$PG" pg_dump -U pqcpki -d pqcpki --format=custom --table='pqcpki_*' > "$B/ledger.dump"
(cd "$B" && sha256sum hsm-token.tgz pki-files.tgz ledger.dump > MANIFEST.sha256)
echo "backup_seconds=$(dt "$t" "$(now)")"; ls -l "$B"

echo; echo "### Phase 3: disaster (token, CA files and ledger destroyed)"
rm -rf "$W/token" "$W/pki" "$W/out" "$W/bin"
docker exec "$PG" psql -q -U pqcpki -d pqcpki -c 'DROP TABLE pqcpki_serials, pqcpki_revocations, pqcpki_crl_numbers, pqcpki_used_approvals' >/dev/null
if ./scripts/hsm/run-in-container.sh 'source scripts/hsm/kryoptic-token.sh /home/runner/dr/token >/dev/null; pkcs11-tool --module $PQC_PKI_HSM_MODULE --token-label $PQC_PKI_HSM_TOKEN --login --pin "$(cat $PQC_PKI_HSM_PIN_FILE)" --list-objects --type privkey 2>/dev/null | grep -q root-ca'; then
  echo "FAIL: keys still present after disaster"; exit 1
fi
rm -rf "$W/token"   # the probe above created an empty replacement token
echo "confirmed: no CA keys, no CA files, no ledger"

echo; echo "### Phase 4: restore"
t_restore=$(now)
(cd "$B" && sha256sum -c MANIFEST.sha256)
tar -C "$W" -xzf "$B/hsm-token.tgz"
tar -C "$W" -xzf "$B/pki-files.tgz"
docker exec -i "$PG" pg_restore -U pqcpki -d pqcpki --exit-on-error < "$B/ledger.dump"
echo "restore_seconds=$(dt "$t_restore" "$(now)")"

echo; echo "### Phase 5: verify continuity"
./scripts/hsm/run-in-container.sh 'scripts/dr/phase.sh verify'
echo "RTO_seconds_restore_start_to_first_issuance=$(dt "$t_restore" "$(now)")"
echo "DR-DRILL-OK"
