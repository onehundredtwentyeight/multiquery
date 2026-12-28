package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

// Options controls report rendering.
type Options struct {
	Format     string // "table", "compact", "json", "yaml"
	Verbose    bool
	Quiet      bool
	NoColor    bool
	SkipHeader bool // Skip printing the top header/environment block (already streamed)
}

// IsTerminal reports whether w is connected to an interactive terminal (TTY).
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// RenderHeader writes the target and discovered environment header block.
// Pass durationMs < 0 when rendering before tests complete to omit Elapsed.
func RenderHeader(w io.Writer, tgt model.Target, env model.DiscoveredEnv, durationMs int64, noColor bool) {
	c := palette{enabled: useColor(w, noColor)}
	fmt.Fprintf(w, "%s  %s %s\n", c.cyan("multiquery"), c.bold(tgt.Host), c.dim("("+tgt.URL+")"))
	fmt.Fprintf(w, "%s\n", c.dim(strings.Repeat("─", 78)))
	fmt.Fprintln(w, formatOSLine(c, env, durationMs))

	sysDNS := joinOrNone(env.SystemDNS)
	dhcpDNS := joinOrNone(env.DHCPDNS)
	if env.DHCPNote != "" && len(env.DHCPDNS) > 0 {
		dhcpDNS += " " + c.dim("("+env.DHCPNote+")")
	}
	proxyStr := "none"
	if env.Proxy.Active {
		proxyStr = fmt.Sprintf("%s %s", env.Proxy.Effective, c.dim("("+env.Proxy.Source+")"))
	}
	fmt.Fprintf(w, "  %s %s\n", c.dim("System DNS:"), sysDNS)
	fmt.Fprintf(w, "  %s %s\n", c.dim("DHCP DNS:  "), dhcpDNS)
	fmt.Fprintf(w, "  %s %s\n\n", c.dim("Proxy:     "), proxyStr)
}

// UpdateHeaderElapsed rewrites the OS line in-place on an interactive TTY to append Elapsed duration.
// Must be called immediately after Spinner.Stop() when RenderHeader was printed 5 lines above.
func UpdateHeaderElapsed(w io.Writer, env model.DiscoveredEnv, durationMs int64, noColor bool) {
	c := palette{enabled: useColor(w, noColor)}
	fmt.Fprintf(w, "\033[5A\r\033[2K%s\033[5B\r", formatOSLine(c, env, durationMs))
}

func formatOSLine(c palette, env model.DiscoveredEnv, durationMs int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  %s %s/%s", c.dim("OS:"), env.OS, env.Arch)
	if env.Interface != "" {
		fmt.Fprintf(&b, "  %s %s", c.dim("Iface:"), env.Interface)
	}
	if durationMs >= 0 {
		fmt.Fprintf(&b, "  %s %dms", c.dim("Elapsed:"), durationMs)
	}
	return b.String()
}

// Render writes the report in the requested format.
func Render(w io.Writer, report *model.Report, opts Options) error {
	if opts.Quiet {
		_, err := fmt.Fprintf(w, "[%s] %s\n", report.Analysis.Verdict.Code, report.Analysis.Verdict.Title)
		return err
	}

	switch strings.ToLower(strings.TrimSpace(opts.Format)) {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	case "yaml", "yml":
		enc := yaml.NewEncoder(w)
		enc.SetIndent(2)
		defer enc.Close()
		return enc.Encode(report)
	case "compact":
		return renderCompact(w, report, useColor(w, opts.NoColor))
	default:
		return renderTable(w, report, opts.Verbose, opts.SkipHeader, opts.NoColor)
	}
}

// SaveJSON writes the full report as formatted JSON to a file.
func SaveJSON(path string, report *model.Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func useColor(w io.Writer, noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	return IsTerminal(w)
}

type palette struct {
	enabled bool
}

func (p palette) wrap(code, s string) string {
	if !p.enabled {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func (p palette) bold(s string) string   { return p.wrap("1", s) }
func (p palette) dim(s string) string    { return p.wrap("2", s) }
func (p palette) red(s string) string    { return p.wrap("31;1", s) }
func (p palette) green(s string) string  { return p.wrap("32;1", s) }
func (p palette) yellow(s string) string { return p.wrap("33;1", s) }
func (p palette) cyan(s string) string   { return p.wrap("36;1", s) }

func renderTable(w io.Writer, r *model.Report, verbose bool, skipHeader bool, noColor bool) error {
	c := palette{enabled: useColor(w, noColor)}

	if !skipHeader {
		RenderHeader(w, r.Target, r.Environment, r.DurationMs, noColor)
	}

	// DNS Results Table
	fmt.Fprintf(w, "%s\n", c.bold("DNS Resolution"))
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "  RESOLVER\tPROTO\tHEALTH\tSTATUS\tRTT\tANSWER / DETAIL")

	resAssessMap := make(map[string]model.ResolverAssessment)
	for _, ra := range r.Analysis.Resolvers {
		resAssessMap[ra.ResolverID] = ra
	}

	// Deduplicate display per resolver ID (combining A/AAAA answers nicely)
	seen := make(map[string]bool)
	for _, dq := range r.DNSResults {
		id := dq.Resolver.ID
		if seen[id] {
			continue
		}
		seen[id] = true
		ra := resAssessMap[id]

		proto := string(dq.Resolver.Protocol)
		if dq.Resolver.Route == model.RouteProxy {
			proto += "/proxy"
		}
		healthStr := formatHealth(c, ra.Health)
		statusStr := formatTargetStatus(c, ra.TargetStatus)
		rttStr := fmt.Sprintf("%dms", ra.RTTMs)

		answer := formatDNSAnswer(ra, r.DNSResults, id, verbose)
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", id, proto, healthStr, statusStr, rttStr, answer)
	}
	_ = tw.Flush()
	fmt.Fprintln(w)

	// Connectivity Probes
	if len(r.DirectProbes) > 0 || len(r.ProxyProbes) > 0 {
		fmt.Fprintf(w, "%s\n", c.bold("Connectivity & DPI Probes ("+r.Target.Path+")"))
		ptw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(ptw, "  ROUTE / IP\tSCHEME\tTCP\tTLS / CERT\tHTTP\tRESULT")

		for _, p := range r.DirectProbes {
			label := "direct " + p.IP
			fmt.Fprintf(ptw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
				label,
				p.Scheme,
				formatTCP(c, p.TCP),
				formatTLS(c, p.TLS, p.SNICheck),
				formatHTTP(c, p.HTTP),
				formatProbeVerdict(c, p),
			)
			if verbose {
				fmt.Fprintf(ptw, "    %s\t\t\t\t\t\n", c.dim("resolvers: "+strings.Join(p.ResolverIDs, ", ")))
				if p.TLS.IssuerCN != "" || p.TLS.SubjectCN != "" {
					fmt.Fprintf(ptw, "    %s\t\t\t\t\t\n", c.dim(fmt.Sprintf("cert: CN=%q Issuer=%q (%s)", p.TLS.SubjectCN, p.TLS.IssuerCN, p.TLS.Version)))
				}
				if p.HTTP.Title != "" || p.HTTP.Location != "" {
					fmt.Fprintf(ptw, "    %s\t\t\t\t\t\n", c.dim(fmt.Sprintf("http: bytes=%d sha=%s title=%q loc=%q", p.HTTP.BytesRead, p.HTTP.BodySHA256, p.HTTP.Title, p.HTTP.Location)))
				}
			}
		}

		for _, p := range r.ProxyProbes {
			label := "proxy " + p.ProxyURL
			fmt.Fprintf(ptw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
				label,
				p.Scheme,
				formatTCP(c, p.TCP),
				formatTLS(c, p.TLS, p.SNICheck),
				formatHTTP(c, p.HTTP),
				formatProbeVerdict(c, p),
			)
			if verbose && (p.HTTP.Title != "" || p.HTTP.Location != "") {
				fmt.Fprintf(ptw, "    %s\t\t\t\t\t\n", c.dim(fmt.Sprintf("http: bytes=%d sha=%s title=%q loc=%q", p.HTTP.BytesRead, p.HTTP.BodySHA256, p.HTTP.Title, p.HTTP.Location)))
			}
		}
		_ = ptw.Flush()
		fmt.Fprintln(w)
	}

	// Findings
	if len(r.Analysis.Findings) > 0 {
		fmt.Fprintf(w, "%s\n", c.bold("Findings"))
		for _, f := range r.Analysis.Findings {
			sev := c.yellow("[" + strings.ToUpper(f.Severity) + "]")
			if f.Severity == "high" {
				sev = c.red("[" + strings.ToUpper(f.Severity) + "]")
			} else if f.Severity == "info" {
				sev = c.cyan("[INFO]")
			}
			fmt.Fprintf(w, "  %s %s\n", sev, f.Summary)
			if f.Details != "" {
				fmt.Fprintf(w, "         %s\n", c.dim(f.Details))
			}
		}
		fmt.Fprintln(w)
	}

	// Verdict Banner
	v := r.Analysis.Verdict
	badge := colorVerdictBadge(c, v.Code)
	fmt.Fprintf(w, "%s\n", c.dim(strings.Repeat("─", 78)))
	fmt.Fprintf(w, "  %s %s  %s\n", c.bold("VERDICT:"), badge, c.bold(v.Title))
	fmt.Fprintf(w, "  %s\n", v.Summary)
	if v.EncryptedDNSNote != "" {
		fmt.Fprintf(w, "  %s\n", c.yellow(v.EncryptedDNSNote))
	}
	for _, rec := range v.Recommendations {
		fmt.Fprintf(w, "  %s %s\n", c.cyan("->"), rec)
	}
	return nil
}

func renderCompact(w io.Writer, r *model.Report, color bool) error {
	c := palette{enabled: color}
	for _, ra := range r.Analysis.Resolvers {
		ips := strings.Join(ra.ReturnedIPs, ",")
		if ips == "" {
			ips = ra.SpoofReason
		}
		fmt.Fprintf(w, "%-20s %-6s %-10s %4dms  %s\n", ra.ResolverID, ra.Protocol, ra.TargetStatus, ra.RTTMs, ips)
	}
	for _, p := range r.DirectProbes {
		fmt.Fprintf(w, "direct %-15s %-5s -> %s\n", p.IP, p.Scheme, formatProbeVerdict(c, p))
	}
	for _, p := range r.ProxyProbes {
		fmt.Fprintf(w, "proxy  %-15s %-5s -> %s\n", p.ProxyURL, p.Scheme, formatProbeVerdict(c, p))
	}
	fmt.Fprintf(w, "VERDICT: %s — %s\n", colorVerdictBadge(c, r.Analysis.Verdict.Code), r.Analysis.Verdict.Title)
	return nil
}

func formatHealth(c palette, h model.ResolverHealthStatus) string {
	switch h {
	case model.HealthHealthy:
		return c.green("ok")
	case model.HealthUnreachable:
		return c.red("down")
	case model.HealthHijacked:
		return c.red("hijack")
	case model.HealthError:
		return c.yellow("err")
	default:
		return c.dim("-")
	}
}

func formatTargetStatus(c palette, s string) string {
	switch s {
	case "ok":
		return c.green("OK")
	case "spoofed":
		return c.red("SPOOFED")
	case "blocked_transport":
		return c.red("UNREACH")
	case "nxdomain":
		return c.yellow("NXDOMAIN")
	case "empty":
		return c.yellow("EMPTY")
	default:
		return s
	}
}

func formatDNSAnswer(ra model.ResolverAssessment, all []model.DNSQueryResult, id string, verbose bool) string {
	if ra.TargetStatus == "blocked_transport" {
		for _, r := range all {
			if r.Resolver.ID == id && r.Error != "" {
				if verbose {
					return r.Error
				}
				return string(r.ErrorKind)
			}
		}
		return ra.SpoofReason
	}
	parts := []string{}
	if len(ra.ReturnedIPs) > 0 {
		shown := ra.ReturnedIPs
		suffix := ""
		if !verbose && len(shown) > 3 {
			suffix = fmt.Sprintf(" (+%d)", len(shown)-3)
			shown = shown[:3]
		}
		parts = append(parts, strings.Join(shown, ", ")+suffix)
	}
	if ra.TargetStatus == "spoofed" && ra.SpoofReason != "" {
		parts = append(parts, "["+ra.SpoofReason+"]")
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func formatTCP(c palette, t model.TCPStageResult) string {
	if !t.Attempted {
		return c.dim("-")
	}
	if t.OK {
		if t.RTTMs > 0 {
			return c.green(fmt.Sprintf("ok (%dms)", t.RTTMs))
		}
		return c.green("ok")
	}
	return c.red(string(t.ErrorKind))
}

func formatTLS(c palette, t model.TLSStageResult, sni model.SNICheckResult) string {
	if !t.Attempted {
		return c.dim("-")
	}
	if !t.HandshakeOK {
		msg := string(t.ErrorKind)
		if sni.Attempted && sni.ServerResponded {
			msg += " [SNI-DPI!]"
		}
		return c.red(msg)
	}
	if !t.CertValid {
		return c.red(fmt.Sprintf("%s (CN=%s)", t.CertErrorKind, t.SubjectCN))
	}
	if t.RTTMs > 0 {
		return c.green(fmt.Sprintf("ok (%dms)", t.RTTMs))
	}
	return c.green("ok")
}

func formatHTTP(c palette, h model.HTTPStageResult) string {
	if !h.Attempted {
		return c.dim("-")
	}
	if !h.OK {
		return c.red(string(h.ErrorKind))
	}
	s := fmt.Sprintf("%d", h.StatusCode)
	if h.Location != "" {
		loc := h.Location
		if len(loc) > 32 {
			loc = loc[:32] + "..."
		}
		s += " -> " + loc
	}
	if h.BlockpageMatched != "" {
		return c.red(s + " [blockpage]")
	}
	if h.BodyReadErr != "" {
		return c.red(s + " [" + string(h.BodyReadErrKind) + "]")
	}
	if h.StatusCode >= 200 && h.StatusCode < 400 {
		return c.green(s)
	}
	return c.yellow(s)
}

func formatProbeVerdict(c palette, p model.ProbeResult) string {
	if p.Reachable {
		return c.green(fmt.Sprintf("PASS (%dms)", p.TotalMs))
	}
	return c.red(fmt.Sprintf("FAIL (%dms)", p.TotalMs))
}

func colorVerdictBadge(c palette, code model.VerdictCode) string {
	label := "[" + string(code) + "]"
	switch code {
	case model.VerdictFree, model.VerdictDNSOnly:
		return c.green(label)
	case model.VerdictDNSSpoofedDoHWorks, model.VerdictDirectOKProxyFail, model.VerdictPartialAccess:
		return c.yellow(label)
	default:
		return c.red(label)
	}
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}
