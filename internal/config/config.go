package config

import (
	_ "embed"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

//go:embed default.yaml
var DefaultYAML []byte

// CanaryDomain defines a known-good domain used to verify DNS server health.
type CanaryDomain struct {
	Domain      string   `yaml:"domain" json:"domain"`
	ExpectedIPs []string `yaml:"expected_ips,omitempty" json:"expected_ips,omitempty"`
}

// Settings holds global runtime defaults.
type Settings struct {
	DNSTimeout        Duration       `yaml:"dns_timeout" json:"dns_timeout"`
	ProbeTimeout      Duration       `yaml:"probe_timeout" json:"probe_timeout"`
	Concurrency       int            `yaml:"concurrency" json:"concurrency"`
	MaxIPs            int            `yaml:"max_ips" json:"max_ips"`
	MaxBodyBytes      int64          `yaml:"max_body_bytes" json:"max_body_bytes"`
	UserAgent         string         `yaml:"user_agent" json:"user_agent"`
	ControlSNI        string         `yaml:"control_sni" json:"control_sni"`
	CanaryDomains     []CanaryDomain `yaml:"canary_domains" json:"canary_domains"`
	BlockpagePatterns []string       `yaml:"blockpage_patterns" json:"blockpage_patterns"`
}

// ProviderConfig defines a DNS provider with Plain, DoT, and DoH endpoints.
type ProviderConfig struct {
	Name         string   `yaml:"name" json:"name"`
	Enabled      bool     `yaml:"enabled" json:"enabled"`
	Plain        string   `yaml:"plain,omitempty" json:"plain,omitempty"`
	DoT          string   `yaml:"dot,omitempty" json:"dot,omitempty"`
	DoH          string   `yaml:"doh,omitempty" json:"doh,omitempty"`
	BootstrapIPs []string `yaml:"bootstrap_ips,omitempty" json:"bootstrap_ips,omitempty"`
}

// Config is the top-level YAML configuration schema.
type Config struct {
	Settings  Settings         `yaml:"settings" json:"settings"`
	Providers []ProviderConfig `yaml:"providers" json:"providers"`
}

// Duration is a YAML-friendly time.Duration wrapper.
type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

func (d Duration) MarshalYAML() (any, error) {
	return d.Duration.String(), nil
}

// DefaultPath returns the standard user config path (~/.config/multiquery/config.yaml).
func DefaultPath() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "multiquery", "config.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "multiquery", "config.yaml"), nil
}

// LoadDefault parses the embedded default.yaml configuration.
func LoadDefault() (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(DefaultYAML, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse embedded default config: %w", err)
	}
	normalizeDefaults(&cfg)
	return &cfg, nil
}

// Load loads configuration from an explicit path, or ~/.config/multiquery/config.yaml if present,
// otherwise falls back to the embedded default configuration.
func Load(explicitPath string) (*Config, string, error) {
	base, err := LoadDefault()
	if err != nil {
		return nil, "", err
	}

	path := explicitPath
	if path == "" {
		defaultPath, err := DefaultPath()
		if err == nil {
			if _, statErr := os.Stat(defaultPath); statErr == nil {
				path = defaultPath
			}
		}
	}

	if path == "" {
		return base, "embedded-default", nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read config %q: %w", path, err)
	}

	var userCfg Config
	if err := yaml.Unmarshal(data, &userCfg); err != nil {
		return nil, "", fmt.Errorf("failed to parse config %q: %w", path, err)
	}

	merged := mergeConfigs(base, &userCfg)
	normalizeDefaults(merged)
	return merged, path, nil
}

// WriteDefault writes the embedded default.yaml to targetPath.
func WriteDefault(targetPath string, force bool) (string, error) {
	if targetPath == "" {
		var err error
		targetPath, err = DefaultPath()
		if err != nil {
			return "", err
		}
	}
	if !force {
		if _, err := os.Stat(targetPath); err == nil {
			return "", fmt.Errorf("config already exists at %s (use --force to overwrite)", targetPath)
		}
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		return "", fmt.Errorf("failed to create config directory: %w", err)
	}
	if err := os.WriteFile(targetPath, DefaultYAML, 0o644); err != nil {
		return "", fmt.Errorf("failed to write config: %w", err)
	}
	return targetPath, nil
}

func mergeConfigs(base, override *Config) *Config {
	out := *base
	if override.Settings.DNSTimeout.Duration > 0 {
		out.Settings.DNSTimeout = override.Settings.DNSTimeout
	}
	if override.Settings.ProbeTimeout.Duration > 0 {
		out.Settings.ProbeTimeout = override.Settings.ProbeTimeout
	}
	if override.Settings.Concurrency > 0 {
		out.Settings.Concurrency = override.Settings.Concurrency
	}
	if override.Settings.MaxIPs > 0 {
		out.Settings.MaxIPs = override.Settings.MaxIPs
	}
	if override.Settings.MaxBodyBytes > 0 {
		out.Settings.MaxBodyBytes = override.Settings.MaxBodyBytes
	}
	if override.Settings.UserAgent != "" {
		out.Settings.UserAgent = override.Settings.UserAgent
	}
	if override.Settings.ControlSNI != "" {
		out.Settings.ControlSNI = override.Settings.ControlSNI
	}
	if len(override.Settings.CanaryDomains) > 0 {
		out.Settings.CanaryDomains = override.Settings.CanaryDomains
	}
	if len(override.Settings.BlockpagePatterns) > 0 {
		out.Settings.BlockpagePatterns = override.Settings.BlockpagePatterns
	}
	if len(override.Providers) > 0 {
		out.Providers = override.Providers
	}
	return &out
}

func normalizeDefaults(cfg *Config) {
	if cfg.Settings.DNSTimeout.Duration <= 0 {
		cfg.Settings.DNSTimeout.Duration = 3 * time.Second
	}
	if cfg.Settings.ProbeTimeout.Duration <= 0 {
		cfg.Settings.ProbeTimeout.Duration = 5 * time.Second
	}
	if cfg.Settings.Concurrency <= 0 {
		cfg.Settings.Concurrency = 16
	}
	if cfg.Settings.MaxBodyBytes <= 0 {
		cfg.Settings.MaxBodyBytes = 65536
	}
	if cfg.Settings.UserAgent == "" {
		cfg.Settings.UserAgent = "Mozilla/5.0 (compatible; multiquery/1.0)"
	}
	if cfg.Settings.ControlSNI == "" {
		cfg.Settings.ControlSNI = "example.com"
	}
}

// ExpandResolvers expands configured providers into concrete ResolverSpec items filtered by protocol and provider names.
func (c *Config) ExpandResolvers(allowedProtos map[model.DNSProtocol]bool, providerFilter map[string]bool, useTCP bool) []model.ResolverSpec {
	var specs []model.ResolverSpec
	for _, p := range c.Providers {
		if !p.Enabled {
			continue
		}
		pname := strings.ToLower(strings.TrimSpace(p.Name))
		if len(providerFilter) > 0 && !providerFilter[pname] {
			continue
		}

		if p.Plain != "" && (len(allowedProtos) == 0 || allowedProtos[model.ProtoPlain]) {
			addr := ensurePort(p.Plain, "53")
			specs = append(specs, model.ResolverSpec{
				ID:       pname + "/plain",
				Provider: p.Name,
				Source:   model.SourceConfig,
				Protocol: model.ProtoPlain,
				Address:  addr,
				UseTCP:   useTCP,
				Route:    model.RouteDirect,
			})
		}
		if p.DoT != "" && (len(allowedProtos) == 0 || allowedProtos[model.ProtoDoT]) {
			addr := ensurePort(p.DoT, "853")
			host, _, _ := net.SplitHostPort(addr)
			specs = append(specs, model.ResolverSpec{
				ID:           pname + "/dot",
				Provider:     p.Name,
				Source:       model.SourceConfig,
				Protocol:     model.ProtoDoT,
				Address:      addr,
				ServerName:   host,
				BootstrapIPs: append([]string(nil), p.BootstrapIPs...),
				Route:        model.RouteDirect,
			})
		}
		if p.DoH != "" && (len(allowedProtos) == 0 || allowedProtos[model.ProtoDoH]) {
			var sni string
			if u, err := url.Parse(p.DoH); err == nil {
				sni = u.Hostname()
			}
			specs = append(specs, model.ResolverSpec{
				ID:           pname + "/doh",
				Provider:     p.Name,
				Source:       model.SourceConfig,
				Protocol:     model.ProtoDoH,
				Address:      p.DoH,
				ServerName:   sni,
				BootstrapIPs: append([]string(nil), p.BootstrapIPs...),
				Route:        model.RouteDirect,
			})
		}
	}
	return specs
}

// ParseCustomServer parses a CLI --server argument (e.g. "8.8.8.8", "8.8.8.8:53", "tls://dns.google:853", "https://dns.google/dns-query").
func ParseCustomServer(raw string, index int, useTCP bool) (model.ResolverSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return model.ResolverSpec{}, fmt.Errorf("empty server specification")
	}

	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "https://"):
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return model.ResolverSpec{}, fmt.Errorf("invalid DoH URL %q", raw)
		}
		return model.ResolverSpec{
			ID:         fmt.Sprintf("custom-%d/doh", index),
			Provider:   u.Hostname(),
			Source:     model.SourceCustom,
			Protocol:   model.ProtoDoH,
			Address:    s,
			ServerName: u.Hostname(),
			Route:      model.RouteDirect,
		}, nil
	case strings.HasPrefix(lower, "tls://"), strings.HasPrefix(lower, "dot://"):
		rest := s[6:]
		addr := ensurePort(rest, "853")
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host == "" {
			return model.ResolverSpec{}, fmt.Errorf("invalid DoT server %q", raw)
		}
		return model.ResolverSpec{
			ID:         fmt.Sprintf("custom-%d/dot", index),
			Provider:   host,
			Source:     model.SourceCustom,
			Protocol:   model.ProtoDoT,
			Address:    addr,
			ServerName: host,
			Route:      model.RouteDirect,
		}, nil
	default:
		rest := strings.TrimPrefix(strings.TrimPrefix(s, "udp://"), "tcp://")
		tcp := useTCP || strings.HasPrefix(lower, "tcp://")
		addr := ensurePort(rest, "53")
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host == "" {
			return model.ResolverSpec{}, fmt.Errorf("invalid DNS server %q", raw)
		}
		return model.ResolverSpec{
			ID:       fmt.Sprintf("custom-%d/plain", index),
			Provider: host,
			Source:   model.SourceCustom,
			Protocol: model.ProtoPlain,
			Address:  addr,
			UseTCP:   tcp,
			Route:    model.RouteDirect,
		}, nil
	}
}

func ensurePort(addr, defaultPort string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), defaultPort)
}
