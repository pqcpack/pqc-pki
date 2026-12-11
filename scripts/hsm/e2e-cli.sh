#!/usr/bin/env bash
# End-to-end CLI run with Root, Intermediate and Leaf keys generated and used
# inside a PKCS#11 v3.2 token, under an M-of-N access policy, followed by
# revocation (CRL + delegated OCSP responder) and independent verification
# with OpenSSL.
#
# Runs inside the pqcpki-hsmtest image:
#   ./scripts/hsm/run-in-container.sh scripts/hsm/e2e-cli.sh
#
# With PQCPKI_E2E_ALL_PRODUCTION=1 every command runs under the production
# profile using the Postgres build (deploy/pqc-pki-postgres); PQC_PKI_DB_* and
# PQC_PKI_AUDIT_SINK* must then point at a reachable ledger and WORM sink.
set -euo pipefail
ALL_PROD="${PQCPKI_E2E_ALL_PRODUCTION:-0}"
dev_profile() { if [ "$ALL_PROD" = 1 ]; then export PQC_PKI_PROFILE=production; else export PQC_PKI_PROFILE=development; fi; }
WORK="${1:-$(mktemp -d)}"
mkdir -p "$WORK"
cd "$(dirname "$0")/../.."
source scripts/hsm/kryoptic-token.sh "$WORK/token"
if [ "$ALL_PROD" = 1 ]; then
  (cd deploy/pqc-pki-postgres && CGO_ENABLED=1 go build -o "$WORK/pqc-pki" .)
else
  CGO_ENABLED=1 go build -o "$WORK/pqc-pki" ./cmd/pqc-pki
fi
P="$WORK/pqc-pki"; D="$WORK/pki"; K="$WORK/operator-keys"; O="$WORK/out"
mkdir -p -m 700 "$K"; mkdir -p "$O"
step() { printf '\n=== %s\n' "$*"; }

approve() { # approve <action> <op1,op2> <command...>
  local action=$1 ops=$2; shift 2
  local digest; digest=$("$@" --print-approval-digest | sed -n 's/^digest=//p')
  local flags=() op f
  for op in ${ops//,/ }; do
    f="$K/$op-$action-$RANDOM$RANDOM.json"
    "$P" operator approve --id "$op" --key "$K/$op.key.pem" --action "$action" --digest "$digest" --out "$f" >/dev/null
    flags+=(--approval "$f")
  done
  "$@" "${flags[@]}"
}

step "operator keys + access policy"
for op in alice bob carol; do "$P" operator keygen --id $op --key-out "$K/$op.key.pem" --pub-out "$K/$op.pub.pem" 2>/dev/null; done
"$P" access init --dir "$D" \
  --operator "alice=root-officer+ca-operator+crl-publisher:$K/alice.pub.pem" \
  --operator "bob=root-officer:$K/bob.pub.pem" \
  --operator "carol=key-custodian+registration-authority:$K/carol.pub.pem"

step "Root init in HSM (production profile, 2-of-N approvals)"
export PQC_PKI_PROFILE=production
if "$P" root init --dir "$D" --backend hsm --algorithm ML-DSA-87 --common-name "HSM Root" --org IntelliDiode --validity 10y 2>"$O/denied.txt"; then
  echo "FAIL: root init without approvals succeeded"; exit 1
fi
echo "denied as expected: $(tail -1 "$O/denied.txt")"
approve root.init alice,bob "$P" root init --dir "$D" --backend hsm --algorithm ML-DSA-87 --common-name "HSM Root" --org IntelliDiode --validity 10y
"$P" root export --dir "$D" --backend hsm --out "$O/root.pem"

step "Intermediate in HSM"
dev_profile
approve key.generate carol "$P" intermediate init --dir "$D" --backend hsm --algorithm ML-DSA-65
"$P" intermediate create-csr --dir "$D" --backend hsm --common-name "HSM Issuing CA" --org IntelliDiode --out "$O/inter.csr"
export PQC_PKI_PROFILE=production
approve root.sign-intermediate alice,bob "$P" root sign-intermediate --dir "$D" --backend hsm --csr "$O/inter.csr" \
  --crl-url http://pki.test/root-ca.crl --out "$O/inter.pem"
dev_profile
"$P" intermediate import-certificate --dir "$D" --backend hsm --cert "$O/inter.pem" --root "$O/root.pem"

step "Leaf key in HSM, issuance with RA approval"
"$P" leaf create-csr --dir "$D" --backend hsm --dns svc.intellidiode.local --csr-out "$O/leaf.csr"
approve intermediate.issue-leaf carol "$P" leaf issue --dir "$D" --backend hsm --csr "$O/leaf.csr" --cert-id svc \
  --ocsp-url http://127.0.0.1:18080/ --crl-url http://pki.test/intermediate-ca.crl --out "$O/leaf.pem" --chain-out "$O/chain.pem"

step "OpenSSL independent chain verification"
openssl verify -CAfile "$O/root.pem" -untrusted "$O/inter.pem" "$O/leaf.pem"

step "CRLs + OpenSSL CRL checking (good)"
approve root.crl alice "$P" root crl --dir "$D" --backend hsm
approve intermediate.crl alice "$P" intermediate crl --dir "$D" --backend hsm
cat "$D/root/crl/root-ca.crl.pem" "$D/intermediate/crl/intermediate-ca.crl.pem" > "$O/crls.pem"
openssl crl -in "$D/intermediate/crl/intermediate-ca.crl.pem" -noout -CAfile <(cat "$O/root.pem" "$O/inter.pem") -verify
openssl verify -crl_check_all -CRLfile "$O/crls.pem" -CAfile "$O/root.pem" -untrusted "$O/inter.pem" "$O/leaf.pem"

step "Delegated OCSP responder: own HSM key + short-lived ocsp-signer certificate (RFC 6960 4.2.2.2)"
# In production the responder key sits on a separate token/partition; this
# test uses one token, so only the separation of keys is shown here.
"$P" leaf create-csr --dir "$D" --backend hsm --id ocsp-responder --common-name "HSM OCSP Responder" --csr-out "$O/ocsp.csr"
approve intermediate.issue-leaf carol "$P" leaf issue --dir "$D" --backend hsm --csr "$O/ocsp.csr" --cert-id ocsp-responder-1 \
  --profile ocsp-signer --allow-cn "HSM OCSP Responder" --out "$O/ocsp-responder.pem"
openssl x509 -in "$O/ocsp-responder.pem" -noout -text | grep -E "Not After|OCSP Signing|OCSP No Check|Digital Signature"
if [ "$ALL_PROD" = 1 ]; then
  if timeout 5 "$P" intermediate ocsp-serve --dir "$D" --backend hsm --listen 127.0.0.1:18081 >/dev/null 2>"$O/ocsp-cakey-denied.txt"; then
    echo "FAIL: production OCSP responder started with the CA key"; exit 1
  fi
  grep -q "delegated OCSP responder" "$O/ocsp-cakey-denied.txt" || { echo "FAIL: unexpected refusal:"; cat "$O/ocsp-cakey-denied.txt"; exit 1; }
  echo "denied as expected: $(tail -1 "$O/ocsp-cakey-denied.txt")"
fi
ca_key_uses() { python3 -c 'import json,sys; print(sum(1 for l in open(sys.argv[1]) if (e:=json.loads(l))["action"]=="key.signer_access" and e["resource_id"]=="intermediate-ca"))' "$D/audit/audit.jsonl"; }
BEFORE=$(ca_key_uses)
"$P" intermediate ocsp-serve --dir "$D" --backend hsm --listen 127.0.0.1:18080 \
  --responder-cert "$O/ocsp-responder.pem" --responder-key-id ocsp-responder >"$O/ocsp.log" 2>&1 &
OCSP_PID=$!
trap 'kill $OCSP_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do grep -q listening "$O/ocsp.log" && break; sleep 0.1; done
cat "$O/ocsp.log"
AFTER=$(ca_key_uses)
[ "$BEFORE" = "$AFTER" ] || { echo "FAIL: the OCSP responder accessed the Intermediate CA key"; exit 1; }
echo "Intermediate CA key accesses before/after responder start: $BEFORE/$AFTER (unchanged)"
openssl ocsp -issuer "$O/inter.pem" -cert "$O/leaf.pem" -url http://127.0.0.1:18080/ -CAfile <(cat "$O/root.pem" "$O/inter.pem") -resp_text 2>&1 | grep -E "Responder Id|Cert Status|Response verify|Next Update|Subject: CN" | tee "$O/ocsp-good.txt"
grep -q "Response verify OK" "$O/ocsp-good.txt"
grep -q "Cert Status: good" "$O/ocsp-good.txt"

step "Revoke leaf (ca-operator), republish CRL, re-check with OpenSSL and pqc-pki"
SERIAL=$(openssl x509 -in "$O/leaf.pem" -noout -serial | cut -d= -f2)
approve intermediate.revoke alice "$P" intermediate revoke --dir "$D" --backend hsm --serial "$SERIAL" --reason keyCompromise
openssl ocsp -issuer "$O/inter.pem" -cert "$O/leaf.pem" -url http://127.0.0.1:18080/ -CAfile <(cat "$O/root.pem" "$O/inter.pem") 2>&1 | tee "$O/ocsp-revoked.txt"
grep -q "Response verify OK" "$O/ocsp-revoked.txt"
grep -q ": revoked" "$O/ocsp-revoked.txt"
approve intermediate.crl alice "$P" intermediate crl --dir "$D" --backend hsm
cat "$D/root/crl/root-ca.crl.pem" "$D/intermediate/crl/intermediate-ca.crl.pem" > "$O/crls.pem"
if openssl verify -crl_check_all -CRLfile "$O/crls.pem" -CAfile "$O/root.pem" -untrusted "$O/inter.pem" "$O/leaf.pem" 2>"$O/crl-revoked.txt"; then
  echo "FAIL: OpenSSL accepted a revoked certificate"; exit 1
fi
grep -i "revoked" "$O/crl-revoked.txt"
if "$P" certificate verify --leaf "$O/chain.pem" --root "$O/root.pem" --ocsp --crl "$D/root/crl/root-ca.crl.pem" 2>"$O/pqc-revoked.txt"; then
  echo "FAIL: pqc-pki accepted a revoked certificate"; exit 1
fi
grep -i "revoked" "$O/pqc-revoked.txt" | tail -1

step "Key protection: no private key material on disk; token objects non-extractable"
if grep -rl "PRIVATE KEY" "$D" 2>/dev/null; then echo "FAIL: private key PEM found under $D"; exit 1; fi
echo "no private key files under $D"
pkcs11-tool --module "$PQC_PKI_HSM_MODULE" --token-label "$PQC_PKI_HSM_TOKEN" --login --pin "$(cat "$PQC_PKI_HSM_PIN_FILE")" --list-objects --type privkey 2>/dev/null | grep -E "Private Key|label|Access" || true
"$P" audit verify --dir "$D"
if [ "$ALL_PROD" = 1 ]; then
  step "Remote WORM audit: status and read-back verification"
  "$P" audit status --dir "$D"
  "$P" audit verify-remote --dir "$D"
fi
echo "E2E-HSM-OK"
