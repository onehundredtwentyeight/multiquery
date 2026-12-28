package dnsclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

func testDNSHandler(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	for _, q := range r.Question {
		if q.Name == "example.test." && q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("93.184.216.34"),
			})
		} else {
			m.Rcode = dns.RcodeNameError
		}
	}
	_ = w.WriteMsg(m)
}

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dns.test"},
		DNSNames:     []string{"dns.test", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestPlainDoTDoHQueries(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", testDNSHandler)

	// 1. Plain UDP server
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpSrv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = udpSrv.ActivateAndServe() }()
	defer func() { _ = udpSrv.Shutdown() }()

	// 2. DoT server
	cert := generateSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	dotSrv := &dns.Server{Listener: ln, Handler: mux}
	go func() { _ = dotSrv.ActivateAndServe() }()
	defer func() { _ = dotSrv.Shutdown() }()

	// 3. DoH server (RFC 8484)
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reqMsg := new(dns.Msg)
		if err := reqMsg.Unpack(body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		respMsg := new(dns.Msg)
		respMsg.SetReply(reqMsg)
		respMsg.Answer = append(respMsg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: reqMsg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("93.184.216.34"),
		})
		packed, _ := respMsg.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	defer dohSrv.Close()

	client := New(2*time.Second, "")
	client.InsecureSkipVerify = true

	specs := []model.ResolverSpec{
		{ID: "mock/plain", Provider: "mock", Source: model.SourceCustom, Protocol: model.ProtoPlain, Address: pc.LocalAddr().String(), Route: model.RouteDirect},
		{ID: "mock/dot", Provider: "mock", Source: model.SourceCustom, Protocol: model.ProtoDoT, Address: ln.Addr().String(), ServerName: "dns.test", Route: model.RouteDirect},
		{ID: "mock/doh", Provider: "mock", Source: model.SourceCustom, Protocol: model.ProtoDoH, Address: dohSrv.URL, BootstrapIPs: []string{"127.0.0.1"}, Route: model.RouteDirect},
	}

	results := client.QueryBatch(context.Background(), specs, []string{"example.test"}, []string{"A"}, 4)
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	for _, r := range results {
		if r.Error != "" {
			t.Errorf("%s failed: %s", r.Resolver.ID, r.Error)
			continue
		}
		if r.RCode != "NOERROR" || len(r.IPs) != 1 || r.IPs[0] != "93.184.216.34" {
			t.Errorf("%s unexpected result: rcode=%s ips=%v", r.Resolver.ID, r.RCode, r.IPs)
		}
	}

	pool := BuildIPPool(results)
	if len(pool) != 1 || len(pool[0].ResolverIDs) != 3 {
		t.Errorf("unexpected IP pool: %+v", pool)
	}
}
