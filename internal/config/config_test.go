package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

func TestLoadDefault(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault() failed: %v", err)
	}
	if len(cfg.Providers) < 5 {
		t.Fatalf("expected >=5 default providers, got %d", len(cfg.Providers))
	}
	for _, p := range cfg.Providers {
		if p.Plain == "" || p.DoT == "" || p.DoH == "" {
			t.Errorf("provider %q must define plain, dot, and doh variants", p.Name)
		}
		if len(p.BootstrapIPs) == 0 {
			t.Errorf("provider %q should define bootstrap_ips", p.Name)
		}
	}

	all := cfg.ExpandResolvers(nil, nil, false)
	if len(all) != len(cfg.Providers)*3 {
		t.Errorf("expected %d expanded resolvers, got %d", len(cfg.Providers)*3, len(all))
	}

	dohOnly := cfg.ExpandResolvers(map[model.DNSProtocol]bool{model.ProtoDoH: true}, map[string]bool{"google": true, "cloudflare": true}, false)
	if len(dohOnly) != 2 {
		t.Errorf("expected 2 filtered DoH resolvers, got %d", len(dohOnly))
	}
}

func TestWriteAndLoadUserConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	written, err := WriteDefault(path, false)
	if err != nil {
		t.Fatalf("WriteDefault failed: %v", err)
	}
	if written != path {
		t.Fatalf("written path = %q, want %q", written, path)
	}
	if _, err := WriteDefault(path, false); err == nil {
		t.Fatalf("expected error overwriting without force")
	}

	custom := []byte("settings:\n  concurrency: 4\n")
	if err := os.WriteFile(path, custom, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, src, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if src != path {
		t.Errorf("src = %q, want %q", src, path)
	}
	if cfg.Settings.Concurrency != 4 {
		t.Errorf("Concurrency = %d, want 4", cfg.Settings.Concurrency)
	}
	// Providers should still inherit from defaults when omitted in user config.
	if len(cfg.Providers) < 5 {
		t.Errorf("expected inherited default providers, got %d", len(cfg.Providers))
	}
}

func TestParseCustomServer(t *testing.T) {
	cases := []struct {
		in       string
		wantProt model.DNSProtocol
		wantAddr string
	}{
		{"8.8.8.8", model.ProtoPlain, "8.8.8.8:53"},
		{"1.1.1.1:5353", model.ProtoPlain, "1.1.1.1:5353"},
		{"tls://dns.google", model.ProtoDoT, "dns.google:853"},
		{"https://dns.google/dns-query", model.ProtoDoH, "https://dns.google/dns-query"},
	}
	for i, tc := range cases {
		spec, err := ParseCustomServer(tc.in, i+1, false)
		if err != nil {
			t.Fatalf("ParseCustomServer(%q) error: %v", tc.in, err)
		}
		if spec.Protocol != tc.wantProt || spec.Address != tc.wantAddr {
			t.Errorf("ParseCustomServer(%q) = (%s, %s), want (%s, %s)", tc.in, spec.Protocol, spec.Address, tc.wantProt, tc.wantAddr)
		}
	}
}
