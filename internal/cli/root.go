package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/onehundredtwentyeight/multiquery/internal/analyzer"
	"github.com/onehundredtwentyeight/multiquery/internal/config"
	"github.com/onehundredtwentyeight/multiquery/internal/discovery"
	"github.com/onehundredtwentyeight/multiquery/internal/dnsclient"
	"github.com/onehundredtwentyeight/multiquery/internal/model"
	"github.com/onehundredtwentyeight/multiquery/internal/output"
	"github.com/onehundredtwentyeight/multiquery/internal/probe"
	"github.com/onehundredtwentyeight/multiquery/internal/target"
	"github.com/onehundredtwentyeight/multiquery/internal/version"
)

type runFlags struct {
	configPath      string
	proto           string
	providers       string
	servers         []string
	noSystemDNS     bool
	noDHCPDNS       bool
	onlyLocal       bool
	recordType      string
	ipv4Only        bool
	ipv6Only        bool
	useTCP          bool
	skipCanary      bool
	dnsOnly         bool
	method          string
	scheme          string
	sniCheck        bool
	headers         []string
	userAgent       string
	followRedirects bool
	insecure        bool
	maxIPs          int
	proxyURL        string
	noProxy         bool
	proxyOnly       bool
	dohViaProxy     string
	dnsTimeout      time.Duration
	probeTimeout    time.Duration
	concurrency     int
	outputFormat    string
	verbose         bool
	quiet           bool
	noColor         bool
	savePath        string
}

// Execute runs the root CLI and returns the desired process exit code.
func Execute() int {
	exitCode := 0
	cmd := newRootCmd(&exitCode)
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return exitCode
}

const noArgsHelpText = `multiquery queries multiple DNS resolvers (System, DHCP, Plain, DoT, DoH),
checks resolver health and DNS spoofing, and probes resolved IPs directly and
through any active proxy to diagnose DNS tampering and DPI/network blocking.

Usage:
  multiquery <domain-or-url> [flags]
  multiquery [command]

Quick Start:
  # Full domain check (System + DHCP + Plain/DoT/DoH + Direct/Proxy probes + DPI analysis)
  multiquery example.com

  # Check a specific file/path (DNS for example.com, HTTP request to /linkfile)
  multiquery example.com/linkfile

  # Verbose output (TLS certificates, headers, resolvers per IP)
  multiquery https://example.com/robots.txt -v

  # DNS collection only, without HTTP/TLS probing
  multiquery google.com --dns-only

  # Filter by providers and DNS protocols
  multiquery example.com --providers google,cloudflare,quad9 --proto plain,doh

  # Add ad-hoc custom DNS servers
  multiquery example.com -s 9.9.9.10 -s tls://dns.quad9.net -s https://dns.google/dns-query

  # Ignore active system proxy or specify a custom proxy
  multiquery example.com --no-proxy
  multiquery example.com --proxy socks5://127.0.0.1:1080

  # Machine-readable output and saving the full JSON report
  multiquery example.com -o json
  multiquery example.com --save report.json

Run 'multiquery --help' for the full list of commands and flags.
`

func newRootCmd(exitCode *int) *cobra.Command {
	f := &runFlags{}

	root := &cobra.Command{
		Use:   "multiquery <domain-or-url>",
		Short: "Multi-resolver DNS lookup & DPI censorship diagnostic tool",
		Long: `multiquery queries multiple DNS resolvers (System, DHCP, Plain, DoT, DoH),
checks resolver health and DNS spoofing, and probes resolved IPs directly and
through any active proxy to diagnose DNS tampering and DPI/network blocking.`,
		Args:          cobra.MaximumNArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				_, err := fmt.Fprint(cmd.OutOrStdout(), noArgsHelpText)
				*exitCode = 0
				return err
			}
			code, err := runDiagnostics(cmd.Context(), args[0], f)
			if err != nil {
				return err
			}
			*exitCode = code
			return nil
		},
	}

	fl := root.Flags()
	// Config & DNS flags
	fl.StringVarP(&f.configPath, "config", "c", "", "Path to YAML configuration file")
	fl.StringVar(&f.proto, "proto", "all", "DNS protocols to query: all, plain, dot, doh (comma-separated)")
	fl.StringVar(&f.providers, "providers", "", "Filter public providers by name (comma-separated, e.g. google,cloudflare)")
	fl.StringArrayVarP(&f.servers, "server", "s", nil, "Add custom DNS server (e.g. 1.1.1.1, tls://dns.google, https://dns.google/dns-query)")
	fl.BoolVar(&f.noSystemDNS, "no-system-dns", false, "Skip system-configured DNS servers")
	fl.BoolVar(&f.noDHCPDNS, "no-dhcp-dns", false, "Skip DHCP-discovered DNS servers")
	fl.BoolVar(&f.onlyLocal, "only-local", false, "Query only system and DHCP DNS servers (skip config providers)")
	fl.StringVarP(&f.recordType, "type", "t", "A", "DNS record type to query: A, AAAA, BOTH, CNAME")
	fl.BoolVarP(&f.ipv4Only, "ipv4", "4", false, "Query IPv4 (A) records only")
	fl.BoolVarP(&f.ipv6Only, "ipv6", "6", false, "Query IPv6 (AAAA) records only")
	fl.BoolVar(&f.useTCP, "tcp", false, "Use TCP instead of UDP for plain DNS queries")
	fl.BoolVar(&f.skipCanary, "skip-canary", false, "Skip canary domain health checks on DNS servers")

	// Probe & DPI flags
	fl.BoolVar(&f.dnsOnly, "dns-only", false, "Only collect DNS records without TCP/TLS/HTTP probing")
	fl.StringVar(&f.method, "method", "GET", "HTTP method for connectivity probes (GET, HEAD)")
	fl.StringVar(&f.scheme, "scheme", "", "Probe scheme override: https, http, both (defaults to URL scheme or https)")
	fl.BoolVar(&f.sniCheck, "sni-check", true, "Run control SNI handshake on TLS RST/timeout to confirm SNI-based DPI")
	fl.StringArrayVarP(&f.headers, "header", "H", nil, "Custom HTTP header 'Key: Value' (repeatable)")
	fl.StringVarP(&f.userAgent, "user-agent", "A", "", "Custom HTTP User-Agent")
	fl.BoolVarP(&f.followRedirects, "follow-redirects", "L", false, "Follow HTTP redirects during proxy probe")
	fl.BoolVarP(&f.insecure, "insecure", "k", false, "Continue HTTP check even when TLS certificate is invalid (still flagged)")
	fl.IntVar(&f.maxIPs, "max-ips", -1, "Maximum unique IPs to probe directly (0 = unlimited, -1 = config default)")

	// Proxy flags
	fl.StringVar(&f.proxyURL, "proxy", "", "Explicit proxy URL (http://..., https://..., socks5://...)")
	fl.BoolVar(&f.noProxy, "no-proxy", false, "Ignore active system proxy and run direct checks only")
	fl.BoolVar(&f.proxyOnly, "proxy-only", false, "Run connectivity probes only via proxy (skip direct probes)")
	fl.StringVar(&f.dohViaProxy, "doh-via-proxy", "auto", "Query DoH via proxy: never, auto (retry failed direct DoH), always")

	// Performance & timeouts
	fl.DurationVar(&f.dnsTimeout, "dns-timeout", 0, "Per-query DNS timeout (default from config, 3s)")
	fl.DurationVar(&f.probeTimeout, "probe-timeout", 0, "Per-probe TCP/TLS/HTTP timeout (default from config, 5s)")
	fl.IntVarP(&f.concurrency, "concurrency", "j", 0, "Maximum concurrent network requests (default from config, 16)")

	// Output flags
	fl.StringVarP(&f.outputFormat, "output", "o", "table", "Output format: table, compact, json, yaml")
	fl.BoolVarP(&f.verbose, "verbose", "v", false, "Show verbose TLS, HTTP, and error details")
	fl.BoolVarP(&f.quiet, "quiet", "q", false, "Print only the final verdict line")
	fl.BoolVar(&f.noColor, "no-color", false, "Disable ANSI colors")
	fl.StringVar(&f.savePath, "save", "", "Also save full JSON report to the specified file path")

	// Subcommands
	root.AddCommand(newConfigCmd())
	root.AddCommand(newProvidersCmd())
	root.AddCommand(newVersionCmd())

	return root
}

func runDiagnostics(ctx context.Context, rawTarget string, f *runFlags) (int, error) {
	start := time.Now()

	cfg, _, err := config.Load(f.configPath)
	if err != nil {
		return 1, err
	}

	// Apply CLI overrides to settings
	dnsTimeout := cfg.Settings.DNSTimeout.Duration
	if f.dnsTimeout > 0 {
		dnsTimeout = f.dnsTimeout
	}
	probeTimeout := cfg.Settings.ProbeTimeout.Duration
	if f.probeTimeout > 0 {
		probeTimeout = f.probeTimeout
	}
	concurrency := cfg.Settings.Concurrency
	if f.concurrency > 0 {
		concurrency = f.concurrency
	}
	maxIPs := cfg.Settings.MaxIPs
	if f.maxIPs >= 0 {
		maxIPs = f.maxIPs
	}
	userAgent := cfg.Settings.UserAgent
	if f.userAgent != "" {
		userAgent = f.userAgent
	}

	// 1. Parse target
	defaultScheme := "https"
	if strings.EqualFold(f.scheme, "http") {
		defaultScheme = "http"
	}
	tgt, err := target.Parse(rawTarget, defaultScheme)
	if err != nil {
		return 1, err
	}

	// 2. Discover OS DNS, DHCP DNS, and system proxy
	env := discovery.Discover(ctx)
	if f.noProxy {
		env.Proxy = model.ProxyInfo{Source: "disabled", Active: false}
	} else if f.proxyURL != "" {
		env.Proxy = model.ProxyInfo{
			Source:    "flag",
			Effective: normalizeCLIProxy(f.proxyURL),
			Active:    true,
		}
	}

	// 3. Build list of DNS resolvers to query
	specs, err := buildResolverList(cfg, env, f)
	if err != nil {
		return 1, err
	}
	if len(specs) == 0 {
		return 1, fmt.Errorf("no DNS resolvers configured or discovered (check flags/config)")
	}

	// Stream header + live spinner immediately on interactive TTY in table mode
	// so the user sees environment info and progress while tests run.
	fmtLower := strings.ToLower(strings.TrimSpace(f.outputFormat))
	isTableMode := !f.quiet && (fmtLower == "" || fmtLower == "table")
	liveUI := isTableMode && output.IsTerminal(os.Stdout)

	var spin *output.Spinner
	if liveUI {
		output.RenderHeader(os.Stdout, tgt, env, -1, f.noColor)
		spin = output.NewSpinner(os.Stdout, f.noColor)
		initialStage := fmt.Sprintf("Querying DNS for %s (%d resolvers)...", tgt.Host, len(specs))
		if !f.skipCanary && len(cfg.Settings.CanaryDomains) > 0 {
			initialStage = fmt.Sprintf("Checking DNS health (%d resolvers)...", len(specs))
		}
		spin.Start(initialStage)
		defer spin.Stop()
	}

	// 4. Determine DNS query types
	qtypes := resolveQTypes(f)

	// 5. Execute Layer-1 DNS Measurement (Canary + Target)
	dc := dnsclient.New(dnsTimeout, env.Proxy.Effective)

	var canaryResults []model.DNSQueryResult
	if !f.skipCanary && len(cfg.Settings.CanaryDomains) > 0 {
		canaryDomains := make([]string, 0, len(cfg.Settings.CanaryDomains))
		for _, c := range cfg.Settings.CanaryDomains {
			canaryDomains = append(canaryDomains, c.Domain)
		}
		canaryResults = dc.QueryBatch(ctx, specs, canaryDomains, []string{"A"}, concurrency)
	}

	if spin != nil {
		spin.SetStage(fmt.Sprintf("Querying DNS for %s (%d resolvers)...", tgt.Host, len(specs)))
	}
	dnsResults := dc.QueryBatch(ctx, specs, []string{tgt.Host}, qtypes, concurrency)

	// Optional DoH-via-proxy check when proxy is active
	dohProxyMode := strings.ToLower(strings.TrimSpace(f.dohViaProxy))
	if env.Proxy.Active && (dohProxyMode == "auto" || dohProxyMode == "always") {
		var proxyDoHSpecs []model.ResolverSpec
		failedDirectDoH := make(map[string]bool)
		for _, r := range dnsResults {
			if r.Resolver.Protocol == model.ProtoDoH && r.Error != "" {
				failedDirectDoH[r.Resolver.ID] = true
			}
		}
		for _, s := range specs {
			if s.Protocol != model.ProtoDoH || s.Route == model.RouteProxy {
				continue
			}
			if dohProxyMode == "always" || failedDirectDoH[s.ID] {
				ps := s
				ps.ID = s.ID + "(proxy)"
				ps.Route = model.RouteProxy
				proxyDoHSpecs = append(proxyDoHSpecs, ps)
			}
		}
		if len(proxyDoHSpecs) > 0 {
			if spin != nil {
				spin.SetStage(fmt.Sprintf("Retrying %d DoH resolvers via proxy...", len(proxyDoHSpecs)))
			}
			extra := dc.QueryBatch(ctx, proxyDoHSpecs, []string{tgt.Host}, qtypes, concurrency)
			dnsResults = append(dnsResults, extra...)
		}
	}

	ipPool := dnsclient.BuildIPPool(dnsResults)

	// 6. Execute Layer-1 Connectivity & DPI Probing (Direct per IP + Proxy)
	var directProbes, proxyProbes []model.ProbeResult
	if !f.dnsOnly {
		if spin != nil {
			probeCount := len(ipPool)
			if maxIPs > 0 && probeCount > maxIPs {
				probeCount = maxIPs
			}
			if env.Proxy.Active {
				spin.SetStage(fmt.Sprintf("Probing %d IP(s) directly & via proxy (%s)...", probeCount, tgt.Path))
			} else {
				spin.SetStage(fmt.Sprintf("Probing %d IP(s) directly (%s)...", probeCount, tgt.Path))
			}
		}
		customHeaders := parseHeaders(f.headers)
		prober := probe.New(probe.Options{
			Timeout:           probeTimeout,
			Method:            f.method,
			UserAgent:         userAgent,
			Headers:           customHeaders,
			FollowRedirects:   f.followRedirects,
			Insecure:          f.insecure,
			MaxBodyBytes:      cfg.Settings.MaxBodyBytes,
			SNICheck:          f.sniCheck,
			ControlSNI:        cfg.Settings.ControlSNI,
			BlockpagePatterns: cfg.Settings.BlockpagePatterns,
			Concurrency:       concurrency,
		})

		schemes := resolveProbeSchemes(tgt, f.scheme)

		if !f.proxyOnly && len(ipPool) > 0 {
			directProbes = prober.ProbeDirectBatch(ctx, tgt, ipPool, schemes, maxIPs)
		}
		if env.Proxy.Active && env.Proxy.Effective != "" {
			for _, sch := range schemes {
				proxyProbes = append(proxyProbes, prober.ProbeViaProxy(ctx, tgt, env.Proxy.Effective, sch))
			}
		}
	}

	// 7. Assemble Report & Run Layer-2 Analysis
	if spin != nil {
		spin.SetStage("Analyzing DNS spoofing & DPI findings...")
	}
	report := &model.Report{
		Timestamp:     start.UTC(),
		Version:       version.Version,
		Target:        tgt,
		Environment:   env,
		CanaryResults: canaryResults,
		DNSResults:    dnsResults,
		IPPool:        ipPool,
		DirectProbes:  directProbes,
		ProxyProbes:   proxyProbes,
	}
	report.Analysis = analyzer.Analyze(report, cfg.Settings.CanaryDomains, f.dnsOnly)
	report.DurationMs = time.Since(start).Milliseconds()

	if spin != nil {
		spin.Stop()
		output.UpdateHeaderElapsed(os.Stdout, env, report.DurationMs, f.noColor)
	}

	// 8. Render output & optional JSON save
	if f.savePath != "" {
		if err := output.SaveJSON(f.savePath, report); err != nil {
			return 1, fmt.Errorf("failed to save report to %s: %w", f.savePath, err)
		}
	}

	if err := output.Render(os.Stdout, report, output.Options{
		Format:     f.outputFormat,
		Verbose:    f.verbose,
		Quiet:      f.quiet,
		NoColor:    f.noColor,
		SkipHeader: liveUI,
	}); err != nil {
		return 1, err
	}

	return report.Analysis.Verdict.ExitCode, nil
}

func buildResolverList(cfg *config.Config, env model.DiscoveredEnv, f *runFlags) ([]model.ResolverSpec, error) {
	var specs []model.ResolverSpec

	allowedProtos, err := parseProtoFilter(f.proto)
	if err != nil {
		return nil, err
	}
	providerFilter := parseCSVSet(f.providers)

	// 1. System DNS
	if !f.noSystemDNS {
		for i, ip := range env.SystemDNS {
			specs = append(specs, model.ResolverSpec{
				ID:       fmt.Sprintf("system-%d", i+1),
				Provider: "system",
				Source:   model.SourceSystem,
				Protocol: model.ProtoPlain,
				Address:  net.JoinHostPort(ip, "53"),
				UseTCP:   f.useTCP,
				Route:    model.RouteDirect,
			})
		}
	}

	// 2. DHCP DNS (always kept separate from system DNS even if IPs differ, and deduplicated only if identical to another DHCP IP)
	if !f.noDHCPDNS {
		for i, ip := range env.DHCPDNS {
			specs = append(specs, model.ResolverSpec{
				ID:       fmt.Sprintf("dhcp-%d", i+1),
				Provider: "dhcp",
				Source:   model.SourceDHCP,
				Protocol: model.ProtoPlain,
				Address:  net.JoinHostPort(ip, "53"),
				UseTCP:   f.useTCP,
				Route:    model.RouteDirect,
			})
		}
	}

	// 3. Configured public providers (Plain / DoT / DoH)
	if !f.onlyLocal {
		specs = append(specs, cfg.ExpandResolvers(allowedProtos, providerFilter, f.useTCP)...)
	}

	// 4. Ad-hoc --server flags
	for i, raw := range f.servers {
		spec, err := config.ParseCustomServer(raw, i+1, f.useTCP)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}

	return specs, nil
}

func parseProtoFilter(raw string) (map[model.DNSProtocol]bool, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "all" {
		return nil, nil
	}
	m := make(map[model.DNSProtocol]bool)
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		switch p {
		case "plain", "udp", "tcp":
			m[model.ProtoPlain] = true
		case "dot", "tls":
			m[model.ProtoDoT] = true
		case "doh", "https":
			m[model.ProtoDoH] = true
		case "":
			continue
		default:
			return nil, fmt.Errorf("unknown DNS protocol %q (use all, plain, dot, doh)", p)
		}
	}
	return m, nil
}

func parseCSVSet(raw string) map[string]bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	m := make(map[string]bool)
	for _, part := range strings.Split(s, ",") {
		if v := strings.ToLower(strings.TrimSpace(part)); v != "" {
			m[v] = true
		}
	}
	return m
}

func resolveQTypes(f *runFlags) []string {
	if f.ipv4Only && f.ipv6Only {
		return []string{"A", "AAAA"}
	}
	if f.ipv4Only {
		return []string{"A"}
	}
	if f.ipv6Only {
		return []string{"AAAA"}
	}
	switch strings.ToUpper(strings.TrimSpace(f.recordType)) {
	case "BOTH", "A+AAAA":
		return []string{"A", "AAAA"}
	case "AAAA":
		return []string{"AAAA"}
	case "CNAME":
		return []string{"CNAME"}
	default:
		return []string{"A"}
	}
}

func resolveProbeSchemes(tgt model.Target, flagScheme string) []string {
	switch strings.ToLower(strings.TrimSpace(flagScheme)) {
	case "both":
		return []string{"https", "http"}
	case "http":
		return []string{"http"}
	case "https":
		return []string{"https"}
	default:
		return []string{tgt.Scheme}
	}
}

func parseHeaders(raw []string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	m := make(map[string]string)
	for _, h := range raw {
		if idx := strings.Index(h, ":"); idx != -1 {
			k := strings.TrimSpace(h[:idx])
			v := strings.TrimSpace(h[idx+1:])
			if k != "" {
				m[k] = v
			}
		}
	}
	return m
}

func normalizeCLIProxy(raw string) string {
	s := strings.TrimSpace(raw)
	if s != "" && !strings.Contains(s, "://") {
		return "http://" + s
	}
	return s
}

func newConfigCmd() *cobra.Command {
	cfgCmd := &cobra.Command{
		Use:   "config",
		Short: "Manage multiquery configuration",
	}

	var initPath string
	var force bool
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Write default configuration file to ~/.config/multiquery/config.yaml",
		RunE: func(cmd *cobra.Command, args []string) error {
			written, err := config.WriteDefault(initPath, force)
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stdout, "Default configuration written to %s\n", written)
			return nil
		},
	}
	initCmd.Flags().StringVar(&initPath, "path", "", "Destination path for config file")
	initCmd.Flags().BoolVar(&force, "force", false, "Overwrite existing config file")

	var showPath string
	var showFormat string
	showCmd := &cobra.Command{
		Use:   "show",
		Short: "Show effective configuration and discovered system DNS / DHCP / proxy",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, src, err := config.Load(showPath)
			if err != nil {
				return err
			}
			env := discovery.Discover(cmd.Context())
			payload := map[string]any{
				"config_source": src,
				"environment":   env,
				"settings":      cfg.Settings,
				"providers":     cfg.Providers,
			}
			if strings.EqualFold(showFormat, "json") {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(payload)
			}
			enc := yaml.NewEncoder(os.Stdout)
			enc.SetIndent(2)
			defer enc.Close()
			return enc.Encode(payload)
		},
	}
	showCmd.Flags().StringVarP(&showPath, "config", "c", "", "Path to YAML config file")
	showCmd.Flags().StringVarP(&showFormat, "output", "o", "yaml", "Output format: yaml or json")

	cfgCmd.AddCommand(initCmd, showCmd)
	return cfgCmd
}

func newProvidersCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "providers",
		Short: "List configured DNS providers and their Plain / DoT / DoH endpoints",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, src, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stdout, "Config source: %s\n\n", src)
			for _, p := range cfg.Providers {
				state := "enabled"
				if !p.Enabled {
					state = "disabled"
				}
				fmt.Fprintf(os.Stdout, "%-12s [%s]\n", p.Name, state)
				if p.Plain != "" {
					fmt.Fprintf(os.Stdout, "  plain:     %s\n", p.Plain)
				}
				if p.DoT != "" {
					fmt.Fprintf(os.Stdout, "  dot:       %s\n", p.DoT)
				}
				if p.DoH != "" {
					fmt.Fprintf(os.Stdout, "  doh:       %s\n", p.DoH)
				}
				if len(p.BootstrapIPs) > 0 {
					fmt.Fprintf(os.Stdout, "  bootstrap: %s\n", strings.Join(p.BootstrapIPs, ", "))
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", "Path to YAML config file")
	return cmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(version.String())
		},
	}
}
