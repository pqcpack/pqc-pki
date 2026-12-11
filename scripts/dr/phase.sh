#!/usr/bin/env bash
# DR drill phases executed inside the pqcpki-hsmtest container (see dr-drill.sh).
#   phase.sh setup   build a production-profile PKI with state worth losing
#   phase.sh verify  prove continuity after restore
set -euo pipefail
cd "$(dirname "$0")/../.."
W=/home/runner/dr
P="$W/bin/pqc-pki"; D="$W/pki"; K="$W/operator-keys"; O="$W/out"
export PQC_PKI_PROFILE=production
source scripts/hsm/kryoptic-token.sh "$W/token" >/dev/null
step() { printf '\n=== %s\n' "$*"; }
approve() {
  local action=$1 ops=$2; shift 2
  local digest; digest=$("$@" --print-approval-digest | sed -n 's/^digest=//p')
  local flags=() op f
  for op in ${ops//,/ }; do
    f="$K/$op-$action-$(date +%s%N).json"
    "$P" operator approve --id "$op" --key "$K/$op.key.pem" --action "$action" --digest "$digest" --out "$f" >/dev/null
    flags+=(--approval "$f")
    LAST_APPROVAL="$f"
  done
  "$@" "${flags[@]}"
}
build() { mkdir -p "$W/bin"; (cd deploy/pqc-pki-postgres && CGO_ENABLED=1 go build -o "$P" .); }

case "${1:-}" in
setup)
  build
  mkdir -p -m 700 "$K"; mkdir -p "$O"
  step "operators + policy"
  for op in alice bob carol; do "$P" operator keygen --id $op --key-out "$K/$op.key.pem" --pub-out "$K/$op.pub.pem" 2>/dev/null >/dev/null; done
  "$P" access init --dir "$D" --operator "alice=root-officer+ca-operator+crl-publisher:$K/alice.pub.pem" \
    --operator "bob=root-officer:$K/bob.pub.pem" --operator "carol=key-custodian+registration-authority:$K/carol.pub.pem" >/dev/null
  step "Root + Intermediate (HSM, dual control)"
  approve root.init alice,bob "$P" root init --dir "$D" --backend hsm --algorithm ML-DSA-87 --common-name "DR Root" --org IntelliDiode --validity 10y >/dev/null
  "$P" root export --dir "$D" --backend hsm --out "$O/root.pem"
  approve key.generate carol "$P" intermediate init --dir "$D" --backend hsm --algorithm ML-DSA-65 >/dev/null
  "$P" intermediate create-csr --dir "$D" --backend hsm --common-name "DR Issuing CA" --org IntelliDiode --out "$O/inter.csr" >/dev/null
  approve root.sign-intermediate alice,bob "$P" root sign-intermediate --dir "$D" --backend hsm --csr "$O/inter.csr" --out "$O/inter.pem" >/dev/null
  "$P" intermediate import-certificate --dir "$D" --backend hsm --cert "$O/inter.pem" --root "$O/root.pem" >/dev/null
  step "issue 3 leaves, revoke #2, publish CRLs"
  for i in 1 2 3; do
    "$P" leaf create-csr --dir "$D" --backend hsm --dns "svc$i.intellidiode.local" --csr-out "$O/svc$i.csr" >/dev/null
    approve intermediate.issue-leaf carol "$P" leaf issue --dir "$D" --backend hsm --csr "$O/svc$i.csr" --cert-id "svc$i" --out "$O/svc$i.pem" >/dev/null
    openssl x509 -in "$O/svc$i.pem" -noout -serial | cut -d= -f2 | tr 'A-F' 'a-f' | sed 's/^0*//' >> "$O/serials-before.txt"
  done
  step "delegated OCSP responder key (HSM) + ocsp-signer certificate"
  "$P" leaf create-csr --dir "$D" --backend hsm --id ocsp-responder --common-name "DR OCSP Responder" --csr-out "$O/ocsp.csr" >/dev/null
  approve intermediate.issue-leaf carol "$P" leaf issue --dir "$D" --backend hsm --csr "$O/ocsp.csr" --cert-id ocsp-responder-1 \
    --profile ocsp-signer --allow-cn "DR OCSP Responder" --out "$O/ocsp-responder.pem" >/dev/null
  approve intermediate.revoke alice "$P" intermediate revoke --dir "$D" --backend hsm --serial "$(sed -n 2p "$O/serials-before.txt")" --reason keyCompromise >/dev/null
  approve intermediate.crl alice "$P" intermediate crl --dir "$D" --backend hsm --json > "$O/crl-before.json"
  cp "$LAST_APPROVAL" "$O/consumed-approval.json"   # identical parameters can be replayed later
  approve root.crl alice "$P" root crl --dir "$D" --backend hsm >/dev/null
  "$P" audit status --dir "$D"
  echo "audit_records_before=$("$P" audit verify --dir "$D" | grep -o '[0-9]* records' | cut -d' ' -f1)" > "$O/state-before.txt"
  echo "crl_number_before=$(grep -o '"crl_number": *"[0-9]*"' "$O/crl-before.json" | grep -o '[0-9]*')" >> "$O/state-before.txt"
  cat "$O/state-before.txt"
  echo "SETUP-OK"
  ;;
verify)
  t0=$(date +%s.%N)
  build
  step "trust anchors and CA keys usable after restore"
  "$P" root verify --dir "$D" --backend hsm | grep -E "PASSED|Expected Key Matched"
  "$P" intermediate verify --dir "$D" --backend hsm --root "$O/root.pem" | head -1
  source "$O/state-before.txt"
  step "revocation state survived (delegated OCSP responder, restored key + ledger)"
  "$P" intermediate ocsp-serve --dir "$D" --backend hsm --listen 127.0.0.1:18090 \
    --responder-cert "$O/ocsp-responder.pem" --responder-key-id ocsp-responder >"$O/ocsp.log" 2>&1 &
  OCSP=$!; trap 'kill $OCSP 2>/dev/null || true' EXIT
  for _ in $(seq 1 50); do grep -q listening "$O/ocsp.log" && break; sleep 0.1; done
  grep "Signing with" "$O/ocsp.log"
  openssl ocsp -issuer "$O/inter.pem" -cert "$O/svc2.pem" -url http://127.0.0.1:18090/ -CAfile <(cat "$O/root.pem" "$O/inter.pem") 2>&1 | grep -E "svc2.pem: (revoked|good)" | tee "$O/ocsp2.txt"
  grep -q revoked "$O/ocsp2.txt"
  openssl ocsp -issuer "$O/inter.pem" -cert "$O/svc1.pem" -url http://127.0.0.1:18090/ -CAfile <(cat "$O/root.pem" "$O/inter.pem") 2>&1 | grep -E "svc1.pem: (revoked|good)" | tee "$O/ocsp1.txt"
  grep -q good "$O/ocsp1.txt"
  step "consumed approvals stay consumed (replay after restore)"
  if "$P" intermediate crl --dir "$D" --backend hsm --approval "$O/consumed-approval.json" 2>"$O/replay.txt"; then
    echo "FAIL: replayed approval accepted after restore"; exit 1
  fi
  tail -1 "$O/replay.txt"
  grep -qi "replay" "$O/replay.txt" || { echo "FAIL: rejection was not replay detection"; exit 1; }
  step "first new issuance after restore (RTO end-point)"
  "$P" leaf create-csr --dir "$D" --backend hsm --dns svc4.intellidiode.local --csr-out "$O/svc4.csr" >/dev/null
  approve intermediate.issue-leaf carol "$P" leaf issue --dir "$D" --backend hsm --csr "$O/svc4.csr" --cert-id svc4 --out "$O/svc4.pem" >/dev/null
  t1=$(date +%s.%N)
  NEW=$(openssl x509 -in "$O/svc4.pem" -noout -serial | cut -d= -f2 | tr 'A-F' 'a-f' | sed 's/^0*//')
  if grep -qx "$NEW" "$O/serials-before.txt"; then echo "FAIL: serial reused"; exit 1; fi
  echo "new serial $NEW not in pre-disaster ledger"
  openssl verify -CAfile "$O/root.pem" -untrusted "$O/inter.pem" "$O/svc4.pem"
  step "CRL numbering continues monotonically"
  approve intermediate.crl alice "$P" intermediate crl --dir "$D" --backend hsm --json > "$O/crl-after.json"
  AFTER=$(grep -o '"crl_number": *"[0-9]*"' "$O/crl-after.json" | grep -o '[0-9]*')
  echo "crl_number before=$crl_number_before after=$AFTER"
  [ "$AFTER" -gt "$crl_number_before" ]
  ENTRIES=$(grep -o '"entries": *[0-9]*' "$O/crl-after.json" | grep -o '[0-9]*$')
  [ "$ENTRIES" = 1 ] || { echo "FAIL: CRL lost revocations ($ENTRIES)"; exit 1; }
  step "audit continuity (local chain + remote WORM copy)"
  "$P" audit verify --dir "$D"
  "$P" audit status --dir "$D"
  "$P" audit verify-remote --dir "$D"
  awk -v a="$t0" -v b="$t1" 'BEGIN { printf "verify_phase_to_first_issuance_seconds=%.1f\n", b-a }'
  echo "VERIFY-OK"
  ;;
*) echo "usage: phase.sh setup|verify"; exit 2 ;;
esac
