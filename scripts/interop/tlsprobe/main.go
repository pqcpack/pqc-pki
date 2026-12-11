// Command tlsprobe is the Go side of the TLS interoperability matrix
// (scripts/interop/run-interop.sh). It uses only crypto/tls.
//
//	tlsprobe server  -addr 127.0.0.1:8443 -chain chain.pem -key key.pem [-client-ca root.pem] [-max-version 1.2]
//	tlsprobe client  -addr 127.0.0.1:8443 -root root.pem -name host [-cert c.pem -key k.pem] [-max-version 1.2]
//	tlsprobe hello   prints the signature_algorithms / signature_algorithms_cert Go's client advertises
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "tlsprobe: "+format+"\n", args...)
	os.Exit(1)
}

func version(raw string) uint16 {
	switch raw {
	case "", "1.3":
		return tls.VersionTLS13
	case "1.2":
		return tls.VersionTLS12
	}
	die("unsupported version %q", raw)
	return 0
}

func pool(path string) *x509.CertPool {
	data, err := os.ReadFile(path)
	if err != nil {
		die("%v", err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(data) {
		die("no certificates in %s", path)
	}
	return p
}

func main() {
	if len(os.Args) < 2 {
		die("usage: tlsprobe server|client|hello [flags]")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8443", "address")
	chain := fs.String("chain", "", "certificate chain PEM")
	key := fs.String("key", "", "private key PEM")
	cert := fs.String("cert", "", "client certificate chain PEM")
	root := fs.String("root", "", "trusted root PEM")
	clientCA := fs.String("client-ca", "", "require client certificates issued under this root")
	name := fs.String("name", "", "server name")
	maxVer := fs.String("max-version", "", "1.2 or 1.3")
	minVer := fs.String("min-version", "", "1.2 or 1.3")
	_ = fs.Parse(os.Args[2:])

	switch os.Args[1] {
	case "server":
		pair, err := tls.LoadX509KeyPair(*chain, *key)
		if err != nil {
			die("load key pair: %v", err)
		}
		cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, MaxVersion: version(*maxVer)}
		if *minVer != "" {
			cfg.MinVersion = version(*minVer)
		}
		if *clientCA != "" {
			cfg.ClientCAs = pool(*clientCA)
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
		ln, err := tls.Listen("tcp", *addr, cfg)
		if err != nil {
			die("listen: %v", err)
		}
		fmt.Printf("listening %s\n", ln.Addr())
		srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			st := r.TLS
			peer := "none"
			if len(st.PeerCertificates) > 0 {
				peer = st.PeerCertificates[0].Subject.String()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tls_version": tls.VersionName(st.Version), "cipher_suite": tls.CipherSuiteName(st.CipherSuite),
				"curve": st.CurveID.String(), "client_cert": peer, "server": "go-crypto/tls",
			})
		})}
		srv.ErrorLog = nil
		_ = srv.Serve(ln)
	case "client":
		cfg := &tls.Config{RootCAs: pool(*root), ServerName: *name, MinVersion: tls.VersionTLS12, MaxVersion: version(*maxVer)}
		if *cert != "" {
			pair, err := tls.LoadX509KeyPair(*cert, *key)
			if err != nil {
				die("load client key pair: %v", err)
			}
			cfg.Certificates = []tls.Certificate{pair}
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", *addr, cfg)
		if err != nil {
			die("handshake: %v", err)
		}
		defer conn.Close()
		st := conn.ConnectionState()
		leaf := st.PeerCertificates[0]
		fmt.Printf("OK %s %s group=%s server_cert_sig=%s server_key=%T chain_len=%d\n",
			tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite), st.CurveID, leaf.SignatureAlgorithm, leaf.PublicKey, len(st.PeerCertificates))
	case "hello":
		printHello()
	default:
		die("unknown mode %q", os.Args[1])
	}
}

var sigNames = map[uint16]string{
	0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
	0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
	0x0807: "ed25519", 0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
	0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1", 0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
}

// printHello captures the ClientHello Go sends and decodes the signature
// algorithm extensions (13 = signature_algorithms, 50 = signature_algorithms_cert).
func printHello() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		die("%v", err)
	}
	go func() {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: "probe.invalid"})
		if err == nil {
			c.Close()
		}
	}()
	conn, err := ln.Accept()
	if err != nil {
		die("%v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		die("%v", err)
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		die("%v", err)
	}
	conn.Close()
	exts, err := clientHelloExtensions(body)
	if err != nil {
		die("%v", err)
	}
	for _, e := range []struct {
		id   uint16
		name string
	}{{13, "signature_algorithms"}, {50, "signature_algorithms_cert"}} {
		data, ok := exts[e.id]
		if !ok {
			fmt.Printf("%s: (absent - falls back to signature_algorithms)\n", e.name)
			continue
		}
		var names []string
		for i := 2; i+1 < len(data); i += 2 {
			v := binary.BigEndian.Uint16(data[i:])
			n := sigNames[v]
			if n == "" {
				n = fmt.Sprintf("0x%04x", v)
			}
			names = append(names, n)
		}
		fmt.Printf("%s: %s\n", e.name, strings.Join(names, ", "))
	}
}

func clientHelloExtensions(b []byte) (map[uint16][]byte, error) {
	if len(b) < 4 || b[0] != 1 {
		return nil, errors.New("not a ClientHello")
	}
	p := 4 + 2 + 32
	if p >= len(b) {
		return nil, errors.New("short hello")
	}
	p += 1 + int(b[p]) // session id
	p += 2 + int(binary.BigEndian.Uint16(b[p:]))
	p += 1 + int(b[p]) // compression
	end := p + 2 + int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	out := map[uint16][]byte{}
	for p+4 <= end && end <= len(b) {
		typ := binary.BigEndian.Uint16(b[p:])
		l := int(binary.BigEndian.Uint16(b[p+2:]))
		out[typ] = b[p+4 : p+4+l]
		p += 4 + l
	}
	return out, nil
}
