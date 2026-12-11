#!/usr/bin/env bash
# TLS 1.3 / ML-DSA interoperability matrix: Go crypto/tls <-> OpenSSL <-> curl,
# using a Root (ML-DSA-87) -> Intermediate (ML-DSA-65) -> Leaf (ML-DSA-44 server,
# ML-DSA-65 client) chain issued by pqc-pki. Prints a result table; exits
# non-zero if any case deviates from its expected outcome.
#
# Usage: scripts/interop/run-interop.sh [workdir]
set -uo pipefail
cd "$(dirname "$0")/../.."
WORK="${1:-$(mktemp -d)}"; mkdir -p "$WORK"
BIN="$WORK/bin"; mkdir -p "$BIN"
go build -o "$BIN/pqc-pki" ./cmd/pqc-pki || exit 1
go build -o "$BIN/tlsprobe" ./scripts/interop/tlsprobe || exit 1
P="$BIN/pqc-pki"; T="$BIN/tlsprobe"; D="$WORK/pki"; O="$WORK/out"; mkdir -p "$O"
PORT_BASE="${PQCPKI_INTEROP_PORT:-18443}"
q() { "$@" >/dev/null 2>&1; }

# ---- PKI (development file backend: leaf keys must be exported for TLS servers) ----
q "$P" root init --dir "$D" --authorized-by interop --algorithm ML-DSA-87 --common-name "Interop Root" --org IntelliDiode
q "$P" intermediate init --dir "$D" --algorithm ML-DSA-65
q "$P" intermediate create-csr --dir "$D" --common-name "Interop Issuing CA" --org IntelliDiode --out "$O/inter.csr"
q "$P" root sign-intermediate --dir "$D" --authorized-by interop --csr "$O/inter.csr" --out "$O/inter.pem"
q "$P" root export --dir "$D" --out "$O/root.pem"
q "$P" intermediate import-certificate --dir "$D" --cert "$O/inter.pem" --root "$O/root.pem"
q "$P" leaf create-csr --dir "$D" --algorithm ML-DSA-44 --dns server.intellidiode.local --ip 127.0.0.1 --key-out "$O/server.key" --csr-out "$O/server.csr"
q "$P" leaf issue --dir "$D" --authorized-by interop --csr "$O/server.csr" --profile server --cert-id server --out "$O/server.pem" --chain-out "$O/server-chain.pem"
q "$P" leaf create-csr --dir "$D" --algorithm ML-DSA-65 --dns client.intellidiode.local --key-out "$O/client.key" --csr-out "$O/client.csr"
q "$P" leaf issue --dir "$D" --authorized-by interop --csr "$O/client.csr" --profile client --cert-id client --out "$O/client.pem" --chain-out "$O/client-chain.pem"
q "$P" root init --dir "$WORK/other" --authorized-by interop --algorithm ML-DSA-87 --common-name "Interop Root" --org IntelliDiode
q "$P" root export --dir "$WORK/other" --out "$O/other-root.pem"
for f in root inter server client other-root; do [ -s "$O/$f.pem" ] || { echo "PKI setup failed ($f)"; exit 1; }; done

# Go 1.27.4 (not 1.27.2) omits ML-DSA from signature_algorithms_cert
# (go.dev/issue/82536), with no override. OpenSSL then refuses ML-DSA-signed
# certificate chains in the affected directions.
HELLO=$("$T" hello | tr '\n' ' ')
GO_CERT_MLDSA=0; echo "$HELLO" | grep -q 'signature_algorithms_cert:.*mldsa' && GO_CERT_MLDSA=1
FAILS=0; LIMITS=0; ROWS=()
record_go_cert() { # cases that need ML-DSA in Go's signature_algorithms_cert
  if [ "$GO_CERT_MLDSA" = 1 ]; then record "$1" ok "$2" "$3"; return; fi
  local actual=fail; [ "$2" = 0 ] && actual=ok
  local verdict=LIMIT
  if [ "$actual" = ok ]; then verdict=FAIL; FAILS=$((FAILS+1)); else LIMITS=$((LIMITS+1)); fi
  ROWS+=("$(printf '| %-58s | %-8s | %-6s | %-4s | %s |' "$1" "fail*" "$actual" "$verdict" "* Go omits ML-DSA from signature_algorithms_cert: $(echo "$3" | head -c 70)")")
}
record() { # record <case> <expected ok|fail> <actual-rc> <detail>
  local actual=fail; [ "$3" = 0 ] && actual=ok
  local verdict=PASS; [ "$actual" = "$2" ] || { verdict=FAIL; FAILS=$((FAILS+1)); }
  ROWS+=("$(printf '| %-58s | %-8s | %-6s | %-4s | %s |' "$1" "$2" "$actual" "$verdict" "$4")")
}
PIDS=()
start() { "$@" >"$O/srv.log" 2>&1 & PIDS+=($!); sleep 0.6; }
stop_all() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; done; PIDS=(); }
trap stop_all EXIT
port=$PORT_BASE
next() { port=$((port+1)); }

sclient() { # sclient <port> [extra args...] -> rc 0 iff verified handshake
  local p=$1; shift
  local out; out=$(echo Q | timeout 10 openssl s_client -connect 127.0.0.1:$p -servername server.intellidiode.local \
    -CAfile "$O/root.pem" -verify_return_error -verify_hostname server.intellidiode.local "$@" 2>&1)
  echo "$out" > "$O/sclient-$p.txt"
  echo "$out" | grep -q "Verify return code: 0 (ok)" && ! echo "$out" | grep -qi "alert"
}
sdetail() { grep -E "^Protocol|Peer signature type|Negotiated TLS1.3 group|Verify return code" "$O/sclient-$1.txt" 2>/dev/null | sed 's/^ *//' | tr '\n' ';' | cut -c1-120; }

# 1. Go server <- Go client
next; start "$T" server -addr 127.0.0.1:$port -chain "$O/server-chain.pem" -key "$O/server.key"
out=$("$T" client -addr 127.0.0.1:$port -root "$O/root.pem" -name server.intellidiode.local 2>&1); rc=$?
record "Go server <- Go client (TLS1.3)" ok $rc "$out"
# 2. Go server <- OpenSSL s_client
sclient $port -tls1_3; rc=$?; record "Go server <- openssl s_client (TLS1.3)" ok $rc "$(sdetail $port)"
# 3. Go server <- curl
out=$(curl -sS --cacert "$O/root.pem" --resolve server.intellidiode.local:$port:127.0.0.1 https://server.intellidiode.local:$port/ 2>&1); rc=$?
record "Go server <- curl $(curl -V | head -1 | awk '{print $2}')" ok $rc "$(echo "$out" | head -c 110)"
# 4. Hostname mismatch rejected by Go client
"$T" client -addr 127.0.0.1:$port -root "$O/root.pem" -name wrong.intellidiode.local >/dev/null 2>&1; rc=$?
record "Go client rejects wrong hostname" fail $rc "x509 hostname verification"
# 5. Chain under an unrelated Root is rejected
"$T" client -addr 127.0.0.1:$port -root "$O/other-root.pem" -name server.intellidiode.local >/dev/null 2>&1; rc=$?
record "Go client rejects chain from an unrelated Root" fail $rc "independent ML-DSA-87 root in pool"
sclient $port -CAfile "$O/other-root.pem"; rc=$?
record "openssl s_client rejects chain from an unrelated Root" fail $rc "unable to get local issuer"
# 6. OpenSSL client forced to TLS 1.2 against Go server (ML-DSA is TLS 1.3-only)
sclient $port -tls1_2; rc=$?; record "Go server <- openssl s_client -tls1_2 (negative)" fail $rc "ML-DSA undefined for TLS1.2"
stop_all

# 7. Go server limited to TLS 1.2 <- Go client (negative)
next; start "$T" server -addr 127.0.0.1:$port -chain "$O/server-chain.pem" -key "$O/server.key" -max-version 1.2
"$T" client -addr 127.0.0.1:$port -root "$O/root.pem" -name server.intellidiode.local >/dev/null 2>&1; rc=$?
record "Go server max TLS1.2 <- Go client (negative)" fail $rc "no ML-DSA certificate usable in TLS1.2"
stop_all

# 8-10. OpenSSL s_server <- Go client / s_client / curl
next; start openssl s_server -accept 127.0.0.1:$port -cert "$O/server.pem" -cert_chain "$O/inter.pem" -key "$O/server.key" -tls1_3 -www
out=$("$T" client -addr 127.0.0.1:$port -root "$O/root.pem" -name server.intellidiode.local 2>&1); rc=$?
record_go_cert "openssl s_server <- Go client" $rc "$out"
sclient $port; rc=$?; record "openssl s_server <- openssl s_client" ok $rc "$(sdetail $port)"
out=$(curl -sS -o /dev/null -w 'HTTP %{http_code}' --cacert "$O/root.pem" --resolve server.intellidiode.local:$port:127.0.0.1 https://server.intellidiode.local:$port/ 2>&1); rc=$?
record "openssl s_server <- curl" ok $rc "$out"
stop_all

# 11-13. Mutual TLS with an ML-DSA-65 client certificate
next; start "$T" server -addr 127.0.0.1:$port -chain "$O/server-chain.pem" -key "$O/server.key" -client-ca "$O/root.pem"
out=$("$T" client -addr 127.0.0.1:$port -root "$O/root.pem" -name server.intellidiode.local -cert "$O/client-chain.pem" -key "$O/client.key" 2>&1); rc=$?
record "mTLS: Go server <- Go client (client cert)" ok $rc "$out"
out=$(curl -sS --cacert "$O/root.pem" --cert "$O/client-chain.pem" --key "$O/client.key" --resolve server.intellidiode.local:$port:127.0.0.1 https://server.intellidiode.local:$port/ 2>&1); rc=$?
record_go_cert "mTLS: Go server <- curl (client cert)" $rc "$(echo "$out" | head -c 110)"
out=$(curl -sS --cacert "$O/root.pem" --resolve server.intellidiode.local:$port:127.0.0.1 https://server.intellidiode.local:$port/ 2>&1); rc=$?
record "mTLS: Go server <- curl WITHOUT client cert (negative)" fail $rc "client certificate required"
stop_all
next; start openssl s_server -accept 127.0.0.1:$port -cert "$O/server.pem" -cert_chain "$O/inter.pem" -key "$O/server.key" -tls1_3 -Verify 2 -CAfile "$O/root.pem" -verify_return_error -www
out=$("$T" client -addr 127.0.0.1:$port -root "$O/root.pem" -name server.intellidiode.local -cert "$O/client-chain.pem" -key "$O/client.key" 2>&1); rc=$?
record_go_cert "mTLS: openssl s_server -Verify <- Go client" $rc "$out"
sclient $port -cert "$O/client.pem" -cert_chain "$O/inter.pem" -key "$O/client.key"; rc=$?
record "mTLS: openssl s_server -Verify <- openssl s_client" ok $rc "$(sdetail $port)"
stop_all

# 16. Chain verification by OpenSSL of pqc-pki certificates
openssl verify -CAfile "$O/root.pem" -untrusted "$O/inter.pem" -purpose sslserver "$O/server.pem" >/dev/null 2>&1; rc=$?
record "openssl verify -purpose sslserver (87->65->44 chain)" ok $rc "mixed ML-DSA parameter sets"
openssl verify -CAfile "$O/root.pem" -untrusted "$O/inter.pem" -purpose sslserver "$O/client.pem" >/dev/null 2>&1; rc=$?
record "openssl verify: client-only cert as sslserver (negative)" fail $rc "EKU enforcement"
"$P" certificate verify --leaf "$O/server-chain.pem" --root "$O/root.pem" --dns server.intellidiode.local --eku server >/dev/null 2>&1; rc=$?
record "pqc-pki certificate verify --eku server" ok $rc ""
"$P" certificate verify --leaf "$O/client-chain.pem" --root "$O/root.pem" --eku server >/dev/null 2>&1; rc=$?
record "pqc-pki verify: client cert as server EKU (negative)" fail $rc ""

echo "# TLS / ML-DSA interoperability matrix"
echo
echo "- Date (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "- Go: $(go version | awk '{print $3}')"
echo "- OpenSSL: $(openssl version)"
echo "- curl: $(curl -V | head -1)"
echo "- Chain: Root ML-DSA-87 -> Intermediate ML-DSA-65 -> server Leaf ML-DSA-44 / client Leaf ML-DSA-65"
echo "- Go ClientHello: $HELLO"
echo
echo "| Case | Expected | Actual | Result | Detail |"
echo "|---|---|---|---|---|"
printf '%s\n' "${ROWS[@]}"
echo
echo "Deviations: $FAILS"
if [ "$LIMITS" -gt 0 ]; then
  echo "Known limitations (LIMIT): $LIMITS. This Go release omits ML-DSA from signature_algorithms_cert (go.dev/issue/82536),"
  echo "so OpenSSL peers refuse ML-DSA-signed chains when the Go side is the client, or the mTLS server requesting a client certificate."
fi
exit $FAILS
