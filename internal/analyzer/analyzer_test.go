package analyzer

import (
	"testing"

	"github.com/onehundredtwentyeight/multiquery/internal/config"
	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

func testCanaries() []config.CanaryDomain {
	return []config.CanaryDomain{
		{Domain: "one.one.one.one", ExpectedIPs: []string{"1.1.1.1", "1.0.0.1"}},
	}
}

func healthyCanary(res model.ResolverSpec) model.DNSQueryResult {
	return model.DNSQueryResult{
		Resolver: res,
		Domain:   "one.one.one.one",
		QType:    "A",
		RCode:    "NOERROR",
		IPs:      []string{"1.1.1.1"},
	}
}

func TestAnalyze_FreeWithDifferentCDNPools(t *testing.T) {
	// Different IPs across resolvers (like google.com) that ALL pass TLS+HTTP must NOT be flagged as spoofing!
	sysRes := model.ResolverSpec{ID: "system-1", Provider: "system", Source: model.SourceSystem, Protocol: model.ProtoPlain}
	gDoH := model.ResolverSpec{ID: "google/doh", Provider: "google", Source: model.SourceConfig, Protocol: model.ProtoDoH}
	cfDoT := model.ResolverSpec{ID: "cloudflare/dot", Provider: "cloudflare", Source: model.SourceConfig, Protocol: model.ProtoDoT}

	rep := &model.Report{
		Target: model.Target{Host: "google.com", URL: "https://google.com/"},
		CanaryResults: []model.DNSQueryResult{
			healthyCanary(sysRes), healthyCanary(gDoH), healthyCanary(cfDoT),
		},
		DNSResults: []model.DNSQueryResult{
			{Resolver: sysRes, Domain: "google.com", QType: "A", RCode: "NOERROR", IPs: []string{"142.250.74.14"}},
			{Resolver: gDoH, Domain: "google.com", QType: "A", RCode: "NOERROR", IPs: []string{"142.250.185.46"}},
			{Resolver: cfDoT, Domain: "google.com", QType: "A", RCode: "NOERROR", IPs: []string{"216.58.210.174"}},
		},
		IPPool: []model.IPPoolEntry{
			{IP: "142.250.74.14", Family: "ipv4", ResolverIDs: []string{"system-1"}},
			{IP: "142.250.185.46", Family: "ipv4", ResolverIDs: []string{"google/doh"}},
			{IP: "216.58.210.174", Family: "ipv4", ResolverIDs: []string{"cloudflare/dot"}},
		},
		DirectProbes: []model.ProbeResult{
			{Route: model.RouteDirect, IP: "142.250.74.14", Scheme: "https", TCP: model.TCPStageResult{OK: true}, TLS: model.TLSStageResult{Attempted: true, HandshakeOK: true, CertValid: true, SubjectCN: "*.google.com"}, HTTP: model.HTTPStageResult{OK: true, StatusCode: 200}, Reachable: true},
			{Route: model.RouteDirect, IP: "142.250.185.46", Scheme: "https", TCP: model.TCPStageResult{OK: true}, TLS: model.TLSStageResult{Attempted: true, HandshakeOK: true, CertValid: true, SubjectCN: "*.google.com"}, HTTP: model.HTTPStageResult{OK: true, StatusCode: 200}, Reachable: true},
			{Route: model.RouteDirect, IP: "216.58.210.174", Scheme: "https", TCP: model.TCPStageResult{OK: true}, TLS: model.TLSStageResult{Attempted: true, HandshakeOK: true, CertValid: true, SubjectCN: "*.google.com"}, HTTP: model.HTTPStageResult{OK: true, StatusCode: 200}, Reachable: true},
		},
	}

	got := Analyze(rep, testCanaries(), false)
	if got.HasDNSSpoofing {
		t.Fatalf("expected HasDNSSpoofing=false for valid CDN IP pools, got true")
	}
	if got.Verdict.Code != model.VerdictFree {
		t.Fatalf("Verdict = %s, want %s", got.Verdict.Code, model.VerdictFree)
	}
}

func TestAnalyze_DNSSpoofedPlain_DoHWorks(t *testing.T) {
	dhcpRes := model.ResolverSpec{ID: "dhcp-1", Provider: "dhcp", Source: model.SourceDHCP, Protocol: model.ProtoPlain}
	gPlain := model.ResolverSpec{ID: "google/plain", Provider: "google", Source: model.SourceConfig, Protocol: model.ProtoPlain}
	gDoH := model.ResolverSpec{ID: "google/doh", Provider: "google", Source: model.SourceConfig, Protocol: model.ProtoDoH}

	rep := &model.Report{
		Target: model.Target{Host: "blocked-dns.example", URL: "https://blocked-dns.example/file"},
		CanaryResults: []model.DNSQueryResult{
			healthyCanary(dhcpRes), healthyCanary(gPlain), healthyCanary(gDoH),
		},
		DNSResults: []model.DNSQueryResult{
			{Resolver: dhcpRes, Domain: "blocked-dns.example", QType: "A", RCode: "NOERROR", IPs: []string{"195.208.1.10"}},
			{Resolver: gPlain, Domain: "blocked-dns.example", QType: "A", RCode: "NOERROR", IPs: []string{"127.0.0.1"}},
			{Resolver: gDoH, Domain: "blocked-dns.example", QType: "A", RCode: "NOERROR", IPs: []string{"93.184.216.34"}},
		},
		IPPool: []model.IPPoolEntry{
			{IP: "93.184.216.34", Family: "ipv4", ResolverIDs: []string{"google/doh"}},
			{IP: "195.208.1.10", Family: "ipv4", ResolverIDs: []string{"dhcp-1"}},
			{IP: "127.0.0.1", Family: "ipv4", IsBogon: true, BogonReason: "loopback/sinkhole", ResolverIDs: []string{"google/plain"}},
		},
		DirectProbes: []model.ProbeResult{
			{
				Route: model.RouteDirect, IP: "93.184.216.34", Scheme: "https",
				TCP:       model.TCPStageResult{OK: true},
				TLS:       model.TLSStageResult{Attempted: true, HandshakeOK: true, CertValid: true, SubjectCN: "blocked-dns.example"},
				HTTP:      model.HTTPStageResult{OK: true, StatusCode: 200},
				Reachable: true,
			},
			{
				Route: model.RouteDirect, IP: "195.208.1.10", Scheme: "https",
				TCP:       model.TCPStageResult{OK: true},
				TLS:       model.TLSStageResult{Attempted: true, HandshakeOK: true, CertValid: false, CertErrorKind: model.ErrTLSCertMismatch, SubjectCN: "warning.rt.ru"},
				Reachable: false,
			},
		},
	}

	got := Analyze(rep, testCanaries(), false)
	if !got.HasDNSSpoofing {
		t.Fatalf("expected HasDNSSpoofing=true")
	}
	if got.Verdict.Code != model.VerdictDNSSpoofedDoHWorks {
		t.Fatalf("Verdict = %s, want %s", got.Verdict.Code, model.VerdictDNSSpoofedDoHWorks)
	}
	if got.Verdict.ExitCode != 2 {
		t.Errorf("ExitCode = %d, want 2", got.Verdict.ExitCode)
	}
}

func TestAnalyze_DirectBlockedTLSSNI_ProxyOK(t *testing.T) {
	gDoH := model.ResolverSpec{ID: "google/doh", Provider: "google", Source: model.SourceConfig, Protocol: model.ProtoDoH}

	rep := &model.Report{
		Target:        model.Target{Host: "dpi.example", URL: "https://dpi.example/page"},
		CanaryResults: []model.DNSQueryResult{healthyCanary(gDoH)},
		DNSResults: []model.DNSQueryResult{
			{Resolver: gDoH, Domain: "dpi.example", QType: "A", RCode: "NOERROR", IPs: []string{"104.16.1.1"}},
		},
		IPPool: []model.IPPoolEntry{
			{IP: "104.16.1.1", Family: "ipv4", ResolverIDs: []string{"google/doh"}},
		},
		DirectProbes: []model.ProbeResult{
			{
				Route: model.RouteDirect, IP: "104.16.1.1", Scheme: "https",
				TCP:      model.TCPStageResult{Attempted: true, OK: true},
				TLS:      model.TLSStageResult{Attempted: true, HandshakeOK: false, ErrorKind: model.ErrTLSRST, Error: "connection reset by peer"},
				SNICheck: model.SNICheckResult{Attempted: true, ControlSNI: "example.com", ServerResponded: true},
			},
		},
		ProxyProbes: []model.ProbeResult{
			{
				Route: model.RouteProxy, ProxyURL: "http://127.0.0.1:2080", Scheme: "https",
				TCP:       model.TCPStageResult{OK: true},
				TLS:       model.TLSStageResult{Attempted: true, HandshakeOK: true, CertValid: true},
				HTTP:      model.HTTPStageResult{OK: true, StatusCode: 200},
				Reachable: true,
			},
		},
	}

	got := Analyze(rep, testCanaries(), false)
	if got.Verdict.Code != model.VerdictDirectBlockedProxyOK {
		t.Fatalf("Verdict = %s, want %s", got.Verdict.Code, model.VerdictDirectBlockedProxyOK)
	}
	foundSNI := false
	for _, f := range got.Findings {
		if f.Category == "tls_sni_dpi" {
			foundSNI = true
		}
	}
	if !foundSNI {
		t.Errorf("expected tls_sni_dpi finding, got %+v", got.Findings)
	}
}

func TestAnalyze_DirectOK_ProxyFail(t *testing.T) {
	gDoH := model.ResolverSpec{ID: "google/doh", Provider: "google", Source: model.SourceConfig, Protocol: model.ProtoDoH}
	rep := &model.Report{
		Target:        model.Target{Host: "local-only.example", URL: "https://local-only.example/"},
		CanaryResults: []model.DNSQueryResult{healthyCanary(gDoH)},
		DNSResults: []model.DNSQueryResult{
			{Resolver: gDoH, Domain: "local-only.example", QType: "A", RCode: "NOERROR", IPs: []string{"93.184.216.34"}},
		},
		IPPool: []model.IPPoolEntry{
			{IP: "93.184.216.34", Family: "ipv4", ResolverIDs: []string{"google/doh"}},
		},
		DirectProbes: []model.ProbeResult{
			{Route: model.RouteDirect, IP: "93.184.216.34", Scheme: "https", TCP: model.TCPStageResult{OK: true}, TLS: model.TLSStageResult{Attempted: true, HandshakeOK: true, CertValid: true}, HTTP: model.HTTPStageResult{OK: true, StatusCode: 200}, Reachable: true},
		},
		ProxyProbes: []model.ProbeResult{
			{Route: model.RouteProxy, ProxyURL: "http://127.0.0.1:2080", Scheme: "https", HTTP: model.HTTPStageResult{Attempted: true, Error: "proxy refused", ErrorKind: model.ErrConnRefused}, Reachable: false},
		},
	}

	got := Analyze(rep, testCanaries(), false)
	if got.Verdict.Code != model.VerdictDirectOKProxyFail {
		t.Fatalf("Verdict = %s, want %s", got.Verdict.Code, model.VerdictDirectOKProxyFail)
	}
	if got.Verdict.ExitCode != 5 {
		t.Errorf("ExitCode = %d, want 5", got.Verdict.ExitCode)
	}
}

func TestAnalyze_NoDNSRecords(t *testing.T) {
	gDoH := model.ResolverSpec{ID: "google/doh", Provider: "google", Source: model.SourceConfig, Protocol: model.ProtoDoH}
	rep := &model.Report{
		Target:        model.Target{Host: "nxdomain.invalid", URL: "https://nxdomain.invalid/"},
		CanaryResults: []model.DNSQueryResult{healthyCanary(gDoH)},
		DNSResults: []model.DNSQueryResult{
			{Resolver: gDoH, Domain: "nxdomain.invalid", QType: "A", RCode: "NXDOMAIN"},
		},
	}
	got := Analyze(rep, testCanaries(), false)
	if got.Verdict.Code != model.VerdictNoDNSRecords {
		t.Fatalf("Verdict = %s, want %s", got.Verdict.Code, model.VerdictNoDNSRecords)
	}
	if got.Verdict.ExitCode != 4 {
		t.Errorf("ExitCode = %d, want 4", got.Verdict.ExitCode)
	}
}

func TestAnalyze_DNSOKUnreachable(t *testing.T) {
	gDoH := model.ResolverSpec{ID: "google/doh", Provider: "google", Source: model.SourceConfig, Protocol: model.ProtoDoH}
	rep := &model.Report{
		Target:        model.Target{Host: "dead.example", URL: "https://dead.example/"},
		CanaryResults: []model.DNSQueryResult{healthyCanary(gDoH)},
		DNSResults: []model.DNSQueryResult{
			{Resolver: gDoH, Domain: "dead.example", QType: "A", RCode: "NOERROR", IPs: []string{"198.51.100.1"}}, // non-bogon test IP below:
		},
	}
	// Use public non-bogon IP for this test
	rep.DNSResults[0].IPs = []string{"93.184.216.34"}
	rep.IPPool = []model.IPPoolEntry{{IP: "93.184.216.34", Family: "ipv4", ResolverIDs: []string{"google/doh"}}}
	rep.DirectProbes = []model.ProbeResult{
		{Route: model.RouteDirect, IP: "93.184.216.34", Scheme: "https", TCP: model.TCPStageResult{Attempted: true, OK: false, ErrorKind: model.ErrTimeout}},
	}

	got := Analyze(rep, testCanaries(), false)
	if got.Verdict.Code != model.VerdictDNSOKUnreachable {
		t.Fatalf("Verdict = %s, want %s", got.Verdict.Code, model.VerdictDNSOKUnreachable)
	}
}
