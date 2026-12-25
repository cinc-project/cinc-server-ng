package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// makeCertificate returns a certificate made from tmpl, self-signed if issuer
// is nil.
func makeCertificate(t *testing.T, tmpl x509.Certificate, issuer *tls.Certificate) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore = time.Now().Add(-48 * time.Hour)
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(time.Hour)
	}
	parent, signer := &tmpl, any(key)
	if issuer != nil {
		parent, signer = issuer.Leaf, issuer.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func writeCertificate(t *testing.T, cert *tls.Certificate) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "server.crt")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// TestSetupClientAcceptsOnlyTheCertificateInTheFile: the client sends a
// password, so another process that took the server's port must not get it.
func TestSetupClientAcceptsOnlyTheCertificateInTheFile(t *testing.T) {
	named := x509.Certificate{DNSNames: []string{"cinc.example.com"}}
	own := makeCertificate(t, named, nil)
	ca := makeCertificate(t, x509.Certificate{
		DNSNames: named.DNSNames, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil)
	wildcard := makeCertificate(t, x509.Certificate{DNSNames: []string{"*.example.com"}}, nil)
	ip := makeCertificate(t, x509.Certificate{IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)}}, nil)
	issued := makeCertificate(t, named, ca)

	for name, tc := range map[string]struct {
		file, served *tls.Certificate
		ok           bool
	}{
		"its own":                         {own, own, true},
		"its own, a wildcard":             {wildcard, wildcard, true},
		"its own, for an address":         {ip, ip, true},
		"its own, from a CA":              {issued, issued, true},
		"another with the same name":      {own, makeCertificate(t, named, nil), false},
		"another with another name":       {own, wildcard, false},
		"one issued by the file's own CA": {ca, issued, false},
	} {
		t.Run(name, func(t *testing.T) {
			requests := 0
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{*tc.served}}
			srv.StartTLS()
			defer srv.Close()

			c, err := newSetupClient(srv.Listener.Addr().String(), writeCertificate(t, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.http.Get(c.base)
			if err == nil {
				_ = resp.Body.Close()
			}
			if tc.ok {
				if err != nil || requests != 1 {
					t.Errorf("err = %v after %d requests, want one request", err, requests)
				}
				return
			}
			if !isOtherCertificate(err) || requests != 0 {
				t.Errorf("err = %v after %d requests, want the certificate refused before any", err, requests)
			}
			if err := c.unreachable(err); !errors.Is(err, errOtherCertificate) {
				t.Errorf("unreachable = %v, want it to say the certificate is another", err)
			}
		})
	}
}

func TestSetupClientExplainsAnUnusableCertificate(t *testing.T) {
	for name, tc := range map[string]struct {
		tmpl x509.Certificate
		want string
	}{
		"no names": {x509.Certificate{}, "subject alternative name"},
		"expired":  {x509.Certificate{DNSNames: []string{"cinc.example.com"}, NotAfter: time.Now().Add(-time.Hour)}, "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newSetupClient("127.0.0.1:443", writeCertificate(t, makeCertificate(t, tc.tmpl, nil)))
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "--tls-cert") {
				t.Errorf("err = %v, want one naming --tls-cert and %q", err, tc.want)
			}
		})
	}
}
