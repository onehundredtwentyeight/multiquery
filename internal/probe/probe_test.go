package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

func makeTestCertAndPool(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: dnsName, Organization: []string{"Test CA"}},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func TestProbeDirectIP_HTTPSPathAndCertValidation(t *testing.T) {
	cert, pool := makeTestCertAndPool(t, "example.test")

	var gotPath, gotHost string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		gotHost = r.Host
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><head><title>Link File OK</title></head><body>hello</body></html>"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	tgt := model.Target{
		Raw:          "https://example.test:" + port + "/linkfile?v=1",
		Host:         "example.test",
		DisplayHost:  "example.test",
		Scheme:       "https",
		Port:         port,
		Path:         "/linkfile?v=1",
		ExplicitPort: true,
	}

	prober := New(Options{
		Timeout:       2 * time.Second,
		CustomRootCAs: pool,
	})
	res := prober.ProbeDirectIP(context.Background(), tgt, "127.0.0.1", []string{"google/doh"}, "https")
	if !res.Reachable {
		t.Fatalf("expected Reachable=true, got %+v", res)
	}
	if !res.TLS.CertValid {
		t.Fatalf("expected CertValid=true, got err=%q", res.TLS.CertError)
	}
	if gotPath != "/linkfile?v=1" {
		t.Errorf("server received path %q, want /linkfile?v=1", gotPath)
	}
	if gotHost == "" {
		t.Errorf("expected non-empty Host header")
	}
	if res.HTTP.StatusCode != 200 || res.HTTP.Title != "Link File OK" {
		t.Errorf("unexpected HTTP result: %+v", res.HTTP)
	}
}

func TestProbeDirectIP_CertMismatchAndBlockpage(t *testing.T) {
	// Server presents a certificate for warning.isp.local instead of target.test
	cert, pool := makeTestCertAndPool(t, "warning.isp.local")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><title>Доступ ограничен</title></html>"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	tgt := model.Target{
		Host:         "target.test",
		Scheme:       "https",
		Port:         port,
		Path:         "/",
		ExplicitPort: true,
	}

	prober := New(Options{
		Timeout:           2 * time.Second,
		CustomRootCAs:     pool,
		BlockpagePatterns: []string{"доступ ограничен"},
	})
	res := prober.ProbeDirectIP(context.Background(), tgt, "127.0.0.1", []string{"dhcp-1"}, "https")
	if res.Reachable {
		t.Fatalf("expected Reachable=false for cert mismatch")
	}
	if !res.TLS.HandshakeOK || res.TLS.CertValid {
		t.Fatalf("expected HandshakeOK=true and CertValid=false, got %+v", res.TLS)
	}
	if res.TLS.CertErrorKind != model.ErrTLSCertMismatch {
		t.Errorf("CertErrorKind = %s, want %s", res.TLS.CertErrorKind, model.ErrTLSCertMismatch)
	}
	if res.TLS.SubjectCN != "warning.isp.local" {
		t.Errorf("SubjectCN = %q, want warning.isp.local", res.TLS.SubjectCN)
	}
}

func TestProbeDirectIP_TCPResetDuringTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Immediately drop connection on ClientHello (simulating DPI RST/EOF)
			_ = c.Close()
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	tgt := model.Target{
		Host:         "blocked.test",
		Scheme:       "https",
		Port:         port,
		Path:         "/",
		ExplicitPort: true,
	}

	prober := New(Options{
		Timeout:  2 * time.Second,
		SNICheck: false,
	})
	res := prober.ProbeDirectIP(context.Background(), tgt, "127.0.0.1", []string{"google/doh"}, "https")
	if !res.TCP.OK {
		t.Fatalf("expected TCP.OK=true, got %+v", res.TCP)
	}
	if res.TLS.HandshakeOK {
		t.Fatalf("expected TLS.HandshakeOK=false")
	}
	if res.TLS.ErrorKind != model.ErrTLSRST && res.TLS.ErrorKind != model.ErrEOF {
		t.Errorf("expected TLS RST/EOF error kind, got %s (%s)", res.TLS.ErrorKind, res.TLS.Error)
	}
}
