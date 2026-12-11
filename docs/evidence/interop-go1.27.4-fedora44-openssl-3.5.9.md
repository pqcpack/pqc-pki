# TLS / ML-DSA interoperability matrix

- Date (UTC): 2026-12-10T19:02:49Z
- Go: go1.27.4
- OpenSSL: OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)
- curl: curl 8.18.0 (x86_64-redhat-linux-gnu) libcurl/8.18.0 OpenSSL/3.5.9 zlib/1.3.1.zlib-ng brotli/1.2.1 libidn2/2.3.8 libpsl/0.21.5 libssh/0.12.2/openssl/zlib nghttp2/1.68.0 ngtcp2/1.22.1 nghttp3/1.18.0 mit-krb5/1.22.2 OpenLDAP/2.6.15
- Chain: Root ML-DSA-87 -> Intermediate ML-DSA-65 -> server Leaf ML-DSA-44 / client Leaf ML-DSA-65
- Go ClientHello: signature_algorithms: mldsa44, mldsa65, mldsa87, rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256, ed25519, rsa_pss_rsae_sha384, rsa_pss_rsae_sha512, rsa_pkcs1_sha256, rsa_pkcs1_sha384, rsa_pkcs1_sha512, ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512 signature_algorithms_cert: rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256, ed25519, rsa_pss_rsae_sha384, rsa_pss_rsae_sha512, rsa_pkcs1_sha256, rsa_pkcs1_sha384, rsa_pkcs1_sha512, ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512, rsa_pkcs1_sha1, ecdsa_sha1 

| Case | Expected | Actual | Result | Detail |
|---|---|---|---|---|
| Go server <- Go client (TLS1.3)                            | ok       | ok     | PASS | OK TLS 1.3 TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 server_cert_sig=ML-DSA-65 server_key=*mldsa.PublicKey chain_len=2 |
| Go server <- openssl s_client (TLS1.3)                     | ok       | ok     | PASS | Peer signature type: mldsa44;Negotiated TLS1.3 group: X25519MLKEM768;Protocol: TLSv1.3;Verify return code: 0 (ok);Verify |
| Go server <- curl 8.18.0                                   | ok       | ok     | PASS | {"cipher_suite":"TLS_AES_128_GCM_SHA256","client_cert":"none","curve":"X25519MLKEM768","server":"go-crypto/tls |
| Go client rejects wrong hostname                           | fail     | fail   | PASS | x509 hostname verification |
| Go client rejects chain from an unrelated Root             | fail     | fail   | PASS | independent ML-DSA-87 root in pool |
| openssl s_client rejects chain from an unrelated Root      | fail     | fail   | PASS | unable to get local issuer |
| Go server <- openssl s_client -tls1_2 (negative)           | fail     | fail   | PASS | ML-DSA undefined for TLS1.2 |
| Go server max TLS1.2 <- Go client (negative)               | fail     | fail   | PASS | no ML-DSA certificate usable in TLS1.2 |
| openssl s_server <- Go client                              | fail*    | fail   | LIMIT | * Go omits ML-DSA from signature_algorithms_cert: tlsprobe: handshake: remote error: tls: handshake failure |
| openssl s_server <- openssl s_client                       | ok       | ok     | PASS | Peer signature type: mldsa44;Negotiated TLS1.3 group: X25519MLKEM768;Protocol: TLSv1.3;Verify return code: 0 (ok); |
| openssl s_server <- curl                                   | ok       | ok     | PASS | HTTP 200 |
| mTLS: Go server <- Go client (client cert)                 | ok       | ok     | PASS | OK TLS 1.3 TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 server_cert_sig=ML-DSA-65 server_key=*mldsa.PublicKey chain_len=2 |
| mTLS: Go server <- curl (client cert)                      | fail*    | fail   | LIMIT | * Go omits ML-DSA from signature_algorithms_cert: curl: (56) OpenSSL SSL_read: OpenSSL/3.5.9: error:0A00045C:SSL routine |
| mTLS: Go server <- curl WITHOUT client cert (negative)     | fail     | fail   | PASS | client certificate required |
| mTLS: openssl s_server -Verify <- Go client                | fail*    | fail   | LIMIT | * Go omits ML-DSA from signature_algorithms_cert: tlsprobe: handshake: remote error: tls: handshake failure |
| mTLS: openssl s_server -Verify <- openssl s_client         | ok       | ok     | PASS | Peer signature type: mldsa44;Negotiated TLS1.3 group: X25519MLKEM768;Protocol: TLSv1.3;Verify return code: 0 (ok); |
| openssl verify -purpose sslserver (87->65->44 chain)       | ok       | ok     | PASS | mixed ML-DSA parameter sets |
| openssl verify: client-only cert as sslserver (negative)   | fail     | fail   | PASS | EKU enforcement |
| pqc-pki certificate verify --eku server                    | ok       | ok     | PASS |  |
| pqc-pki verify: client cert as server EKU (negative)       | fail     | fail   | PASS |  |

Deviations: 0
Known limitations (LIMIT): 3. This Go release omits ML-DSA from signature_algorithms_cert (go.dev/issue/82536),
so OpenSSL peers refuse ML-DSA-signed chains when the Go side is the client, or the mTLS server requesting a client certificate.
