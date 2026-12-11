# Test image: Fedora 44 ships kryoptic 1.5.x (PKCS#11 v3.2 with ML-DSA),
# OpenSC pkcs11-tool, OpenSSL 3.5 and gcc for the cgo PKCS#11 binding.
FROM fedora:44
RUN dnf -y -q install kryoptic kryoptic-tools opensc gcc openssl && dnf clean all
