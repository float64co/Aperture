// (C) Float64 2016 MIT license

// Command tlssrv is a throwaway TLS server used by record_fixtures.sh to produce
// the recorded sessions the decryption tests replay. It writes its session
// secrets to a key log, so never use it for anything real.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"time"
)

// cert creates a certificate in memory with the given expiry.
func cert(notAfter time.Time, selfSigned bool) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "aperture.test", Organization: []string{"Float64 Test"}},
		DNSNames:     []string{"aperture.test", "www.aperture.test"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, &t, &t, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// main parses the flags and serves until killed.
func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	plain := flag.Bool("plain", false, "serve plain HTTP/1.1")
	keylog := flag.String("keylog", "", "TLS key log file")
	maxv := flag.Int("maxtls", 0x0304, "maximum TLS version")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "hello from aperture test server, proto=%s\n", r.Proto)
	})
	mux.HandleFunc("/index.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><body><h1>Aperture</h1><p>secret dashboard</p></body></html>")
	})
	mux.HandleFunc("/data.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"user":"alice","balance":1234}`)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "got %d bytes\n", len(b))
	})
	mux.HandleFunc("/cookie", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "abc123", Path: "/"})                           // no Secure, no HttpOnly
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "safe", Path: "/", Secure: true, HttpOnly: true}) // done right
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark", Path: "/"})                                 // harmless
		io.WriteString(w, "cookies set\n")
	})
	mux.HandleFunc("/gz", func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		z.Write(bytes.Repeat([]byte("compressed aperture payload line\n"), 20))
		z.Close()
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(buf.Bytes())
	})
	mux.HandleFunc("/chunked", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		f := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "chunk %d of the streamed response\n", i)
			f.Flush()
			time.Sleep(20 * time.Millisecond)
		}
	})
	srv := &http.Server{Addr: *addr, Handler: mux}
	if *plain {
		fmt.Println("plain http on", *addr)
		panic(srv.ListenAndServe())
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert(time.Now().Add(365*24*time.Hour), true)}, MaxVersion: uint16(*maxv), MinVersion: tls.VersionTLS12}
	if *keylog != "" {
		f, err := os.OpenFile(*keylog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			panic(err)
		}
		cfg.KeyLogWriter = f
	}
	srv.TLSConfig = cfg
	fmt.Println("https on", *addr)
	panic(srv.ListenAndServeTLS("", ""))
}
