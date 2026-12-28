package model

import "time"

// DNSProtocol represents the DNS transport protocol.
type DNSProtocol string

const (
	ProtoPlain DNSProtocol = "plain"
	ProtoDoT   DNSProtocol = "dot"
	ProtoDoH   DNSProtocol = "doh"
)

// ResolverSource describes where a DNS resolver definition came from.
type ResolverSource string

const (
	SourceSystem ResolverSource = "system"
	SourceDHCP   ResolverSource = "dhcp"
	SourceConfig ResolverSource = "config"
	SourceCustom ResolverSource = "custom"
)

// RouteMode describes whether traffic went direct or via proxy.
type RouteMode string

const (
	RouteDirect RouteMode = "direct"
	RouteProxy  RouteMode = "proxy"
)

// Target represents the parsed user target (domain or full URL with path).
type Target struct {
	Raw          string `json:"raw" yaml:"raw"`
	Host         string `json:"host" yaml:"host"`                 // ASCII/Punycode host used for DNS, SNI, Host header
	DisplayHost  string `json:"display_host" yaml:"display_host"` // Original display host
	Scheme       string `json:"scheme" yaml:"scheme"`             // "https" or "http"
	Port         string `json:"port" yaml:"port"`                 // "443", "80", or explicit custom port
	Path         string `json:"path" yaml:"path"`                 // Path + query, e.g., "/linkfile?a=1"
	URL          string `json:"url" yaml:"url"`                   // Normalized full URL
	ExplicitPort bool   `json:"explicit_port" yaml:"explicit_port"`
	ExplicitHTTP bool   `json:"explicit_http" yaml:"explicit_http"`
}

// ResolverSpec defines a single DNS endpoint to query.
type ResolverSpec struct {
	ID           string         `json:"id" yaml:"id"`
	Provider     string         `json:"provider" yaml:"provider"`
	Source       ResolverSource `json:"source" yaml:"source"`
	Protocol     DNSProtocol    `json:"protocol" yaml:"protocol"`
	Address      string         `json:"address" yaml:"address"` // ip:port for plain/dot, or https://... for doh
	ServerName   string         `json:"server_name,omitempty" yaml:"server_name,omitempty"`
	BootstrapIPs []string       `json:"bootstrap_ips,omitempty" yaml:"bootstrap_ips,omitempty"`
	UseTCP       bool           `json:"use_tcp,omitempty" yaml:"use_tcp,omitempty"`
	Route        RouteMode      `json:"route" yaml:"route"`
}

// ProxyInfo describes a detected or user-configured proxy.
type ProxyInfo struct {
	Source     string   `json:"source" yaml:"source"` // "flag", "env", "macos-scutil", "linux-gsettings", "windows-registry"
	HTTPURL    string   `json:"http_url,omitempty" yaml:"http_url,omitempty"`
	HTTPSURL   string   `json:"https_url,omitempty" yaml:"https_url,omitempty"`
	SOCKSURL   string   `json:"socks_url,omitempty" yaml:"socks_url,omitempty"`
	Effective  string   `json:"effective,omitempty" yaml:"effective,omitempty"` // Primary proxy URL used for probing
	Active     bool     `json:"active" yaml:"active"`
	Exceptions []string `json:"exceptions,omitempty" yaml:"exceptions,omitempty"`
}

// DiscoveredEnv holds OS-discovered DNS servers and proxy settings.
type DiscoveredEnv struct {
	OS        string    `json:"os" yaml:"os"`
	Arch      string    `json:"arch" yaml:"arch"`
	Interface string    `json:"interface,omitempty" yaml:"interface,omitempty"`
	SystemDNS []string  `json:"system_dns" yaml:"system_dns"`
	DHCPDNS   []string  `json:"dhcp_dns" yaml:"dhcp_dns"`
	DHCPNote  string    `json:"dhcp_note,omitempty" yaml:"dhcp_note,omitempty"`
	Proxy     ProxyInfo `json:"proxy" yaml:"proxy"`
	Warnings  []string  `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

// DNSQueryResult captures raw DNS query output for a single resolver + domain + qtype.
type DNSQueryResult struct {
	Resolver  ResolverSpec `json:"resolver" yaml:"resolver"`
	Domain    string       `json:"domain" yaml:"domain"`
	QType     string       `json:"qtype" yaml:"qtype"` // "A", "AAAA", "CNAME"
	RCode     string       `json:"rcode" yaml:"rcode"` // "NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", ""
	IPs       []string     `json:"ips,omitempty" yaml:"ips,omitempty"`
	CNAMEs    []string     `json:"cnames,omitempty" yaml:"cnames,omitempty"`
	MinTTL    uint32       `json:"min_ttl,omitempty" yaml:"min_ttl,omitempty"`
	AD        bool         `json:"ad,omitempty" yaml:"ad,omitempty"`
	Truncated bool         `json:"truncated,omitempty" yaml:"truncated,omitempty"`
	UsedTCP   bool         `json:"used_tcp,omitempty" yaml:"used_tcp,omitempty"`
	RTTMs     int64        `json:"rtt_ms" yaml:"rtt_ms"`
	Error     string       `json:"error,omitempty" yaml:"error,omitempty"`
	ErrorKind ErrorKind    `json:"error_kind,omitempty" yaml:"error_kind,omitempty"`
}

// ErrorKind categorizes low-level network/TLS/HTTP failures for DPI diagnostics.
type ErrorKind string

const (
	ErrNone             ErrorKind = ""
	ErrTimeout          ErrorKind = "timeout"
	ErrConnRefused      ErrorKind = "connection_refused"
	ErrConnReset        ErrorKind = "connection_reset"
	ErrEOF              ErrorKind = "eof"
	ErrNoRoute          ErrorKind = "no_route"
	ErrTLSHandshake     ErrorKind = "tls_handshake_failed"
	ErrTLSTimeout       ErrorKind = "tls_timeout"
	ErrTLSRST           ErrorKind = "tls_reset"
	ErrTLSAlert         ErrorKind = "tls_alert"
	ErrTLSCertMismatch  ErrorKind = "tls_cert_mismatch"
	ErrTLSCertUntrusted ErrorKind = "tls_cert_untrusted"
	ErrTLSCertExpired   ErrorKind = "tls_cert_expired"
	ErrHTTPFailed       ErrorKind = "http_failed"
	ErrMidstreamCut     ErrorKind = "midstream_cut"
	ErrProxyFailed      ErrorKind = "proxy_failed"
	ErrUnknown          ErrorKind = "unknown"
)

// IPPoolEntry maps a deduplicated IP to all resolvers that returned it.
type IPPoolEntry struct {
	IP          string   `json:"ip" yaml:"ip"`
	Family      string   `json:"family" yaml:"family"` // "ipv4" or "ipv6"
	IsBogon     bool     `json:"is_bogon" yaml:"is_bogon"`
	BogonReason string   `json:"bogon_reason,omitempty" yaml:"bogon_reason,omitempty"`
	ResolverIDs []string `json:"resolver_ids" yaml:"resolver_ids"`
	Protocols   []string `json:"protocols" yaml:"protocols"`
}

// TCPStageResult holds Layer-4 TCP connection telemetry.
type TCPStageResult struct {
	Attempted bool      `json:"attempted" yaml:"attempted"`
	OK        bool      `json:"ok" yaml:"ok"`
	RTTMs     int64     `json:"rtt_ms" yaml:"rtt_ms"`
	Error     string    `json:"error,omitempty" yaml:"error,omitempty"`
	ErrorKind ErrorKind `json:"error_kind,omitempty" yaml:"error_kind,omitempty"`
}

// TLSStageResult holds TLS handshake and x509 certificate telemetry.
type TLSStageResult struct {
	Attempted     bool      `json:"attempted" yaml:"attempted"`
	HandshakeOK   bool      `json:"handshake_ok" yaml:"handshake_ok"`
	CertValid     bool      `json:"cert_valid" yaml:"cert_valid"`
	CertError     string    `json:"cert_error,omitempty" yaml:"cert_error,omitempty"`
	CertErrorKind ErrorKind `json:"cert_error_kind,omitempty" yaml:"cert_error_kind,omitempty"`
	Version       string    `json:"version,omitempty" yaml:"version,omitempty"`
	ALPN          string    `json:"alpn,omitempty" yaml:"alpn,omitempty"`
	ServerName    string    `json:"server_name,omitempty" yaml:"server_name,omitempty"`
	SubjectCN     string    `json:"subject_cn,omitempty" yaml:"subject_cn,omitempty"`
	IssuerCN      string    `json:"issuer_cn,omitempty" yaml:"issuer_cn,omitempty"`
	IssuerOrg     string    `json:"issuer_org,omitempty" yaml:"issuer_org,omitempty"`
	SANs          []string  `json:"sans,omitempty" yaml:"sans,omitempty"`
	RTTMs         int64     `json:"rtt_ms" yaml:"rtt_ms"`
	Error         string    `json:"error,omitempty" yaml:"error,omitempty"`
	ErrorKind     ErrorKind `json:"error_kind,omitempty" yaml:"error_kind,omitempty"`
}

// HTTPStageResult holds HTTP response telemetry for the target path.
type HTTPStageResult struct {
	Attempted        bool              `json:"attempted" yaml:"attempted"`
	OK               bool              `json:"ok" yaml:"ok"`
	Method           string            `json:"method,omitempty" yaml:"method,omitempty"`
	URL              string            `json:"url,omitempty" yaml:"url,omitempty"`
	StatusCode       int               `json:"status_code,omitempty" yaml:"status_code,omitempty"`
	StatusText       string            `json:"status_text,omitempty" yaml:"status_text,omitempty"`
	Proto            string            `json:"proto,omitempty" yaml:"proto,omitempty"`
	Location         string            `json:"location,omitempty" yaml:"location,omitempty"`
	ServerHeader     string            `json:"server_header,omitempty" yaml:"server_header,omitempty"`
	ContentType      string            `json:"content_type,omitempty" yaml:"content_type,omitempty"`
	Title            string            `json:"title,omitempty" yaml:"title,omitempty"`
	BytesRead        int64             `json:"bytes_read,omitempty" yaml:"bytes_read,omitempty"`
	BodySHA256       string            `json:"body_sha256,omitempty" yaml:"body_sha256,omitempty"`
	BodyTruncated    bool              `json:"body_truncated,omitempty" yaml:"body_truncated,omitempty"`
	BodyReadErr      string            `json:"body_read_err,omitempty" yaml:"body_read_err,omitempty"`
	BodyReadErrKind  ErrorKind         `json:"body_read_err_kind,omitempty" yaml:"body_read_err_kind,omitempty"`
	TTFBMs           int64             `json:"ttfb_ms" yaml:"ttfb_ms"`
	TotalMs          int64             `json:"total_ms" yaml:"total_ms"`
	BlockpageMatched string            `json:"blockpage_matched,omitempty" yaml:"blockpage_matched,omitempty"`
	Headers          map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	Error            string            `json:"error,omitempty" yaml:"error,omitempty"`
	ErrorKind        ErrorKind         `json:"error_kind,omitempty" yaml:"error_kind,omitempty"`
}

// SNICheckResult records a control TLS handshake using a neutral SNI on the same IP.
type SNICheckResult struct {
	Attempted       bool      `json:"attempted" yaml:"attempted"`
	ControlSNI      string    `json:"control_sni,omitempty" yaml:"control_sni,omitempty"`
	ServerResponded bool      `json:"server_responded" yaml:"server_responded"` // True if TLS ServerHello succeeded (even with cert mismatch)
	Error           string    `json:"error,omitempty" yaml:"error,omitempty"`
	ErrorKind       ErrorKind `json:"error_kind,omitempty" yaml:"error_kind,omitempty"`
}

// ProbeResult captures the full staged connectivity check for a single IP or proxy route.
type ProbeResult struct {
	Route       RouteMode       `json:"route" yaml:"route"`
	ProxyURL    string          `json:"proxy_url,omitempty" yaml:"proxy_url,omitempty"`
	IP          string          `json:"ip,omitempty" yaml:"ip,omitempty"` // Empty for remote-DNS proxy probe
	Scheme      string          `json:"scheme" yaml:"scheme"`
	Port        string          `json:"port" yaml:"port"`
	ResolverIDs []string        `json:"resolver_ids,omitempty" yaml:"resolver_ids,omitempty"`
	TCP         TCPStageResult  `json:"tcp" yaml:"tcp"`
	TLS         TLSStageResult  `json:"tls" yaml:"tls"`
	HTTP        HTTPStageResult `json:"http" yaml:"http"`
	SNICheck    SNICheckResult  `json:"sni_check,omitempty" yaml:"sni_check,omitempty"`
	Reachable   bool            `json:"reachable" yaml:"reachable"` // Passed TCP + valid TLS (if HTTPS) + non-blockpage HTTP
	TotalMs     int64           `json:"total_ms" yaml:"total_ms"`
}

// --- Layer 2: Analysis & Verdict Models ---

// ResolverHealthStatus represents canary test outcome for a resolver.
type ResolverHealthStatus string

const (
	HealthHealthy     ResolverHealthStatus = "healthy"
	HealthUnreachable ResolverHealthStatus = "unreachable"
	HealthHijacked    ResolverHealthStatus = "hijacked"
	HealthError       ResolverHealthStatus = "error"
	HealthSkipped     ResolverHealthStatus = "skipped"
)

// ResolverAssessment summarizes a resolver's health and target query verdict.
type ResolverAssessment struct {
	ResolverID   string               `json:"resolver_id" yaml:"resolver_id"`
	Provider     string               `json:"provider" yaml:"provider"`
	Source       ResolverSource       `json:"source" yaml:"source"`
	Protocol     DNSProtocol          `json:"protocol" yaml:"protocol"`
	Route        RouteMode            `json:"route" yaml:"route"`
	Health       ResolverHealthStatus `json:"health" yaml:"health"`
	HealthReason string               `json:"health_reason,omitempty" yaml:"health_reason,omitempty"`
	TargetStatus string               `json:"target_status" yaml:"target_status"` // "ok", "spoofed", "nxdomain", "empty", "error", "blocked_transport"
	SpoofReason  string               `json:"spoof_reason,omitempty" yaml:"spoof_reason,omitempty"`
	ReturnedIPs  []string             `json:"returned_ips,omitempty" yaml:"returned_ips,omitempty"`
	RTTMs        int64                `json:"rtt_ms" yaml:"rtt_ms"`
}

// IPAssessment classifies a deduplicated IP from the DNS pool.
type IPAssessment struct {
	IP          string   `json:"ip" yaml:"ip"`
	Status      string   `json:"status" yaml:"status"` // "legitimate_working", "legitimate_blocked", "spoofed", "bogon", "untested"
	Reason      string   `json:"reason,omitempty" yaml:"reason,omitempty"`
	BlockStage  string   `json:"block_stage,omitempty" yaml:"block_stage,omitempty"` // "tcp", "tls_sni", "tls_mitm", "http", "midstream"
	ResolverIDs []string `json:"resolver_ids" yaml:"resolver_ids"`
}

// DPIFinding describes a concrete blocking or tampering signal.
type DPIFinding struct {
	Category string `json:"category" yaml:"category"` // "dns_spoof", "dns_transport_block", "ip_block", "tls_sni_dpi", "tls_mitm", "http_block", "midstream_cut", "proxy_mismatch"
	Severity string `json:"severity" yaml:"severity"` // "high", "medium", "info"
	Summary  string `json:"summary" yaml:"summary"`
	Details  string `json:"details,omitempty" yaml:"details,omitempty"`
}

// VerdictCode is the machine-readable final diagnostic code.
type VerdictCode string

const (
	VerdictFree                 VerdictCode = "FREE"
	VerdictDNSSpoofedDoHWorks   VerdictCode = "DNS_SPOOFED_DOH_WORKS"
	VerdictDNSSpoofedAndBlocked VerdictCode = "DNS_SPOOFED_AND_BLOCKED"
	VerdictDirectOKProxyFail    VerdictCode = "DIRECT_OK_PROXY_FAIL"
	VerdictDirectBlockedProxyOK VerdictCode = "DIRECT_BLOCKED_PROXY_OK"
	VerdictDNSOKUnreachable     VerdictCode = "DNS_OK_UNREACHABLE"
	VerdictNoDNSRecords         VerdictCode = "NO_DNS_RECORDS"
	VerdictPartialAccess        VerdictCode = "PARTIAL_ACCESS"
	VerdictDNSOnly              VerdictCode = "DNS_ONLY"
)

// ExitCode maps verdicts to deterministic CLI exit codes.
func (v VerdictCode) ExitCode() int {
	switch v {
	case VerdictFree, VerdictDNSOnly:
		return 0
	case VerdictDNSSpoofedDoHWorks:
		return 2
	case VerdictDNSSpoofedAndBlocked, VerdictDirectBlockedProxyOK, VerdictDNSOKUnreachable, VerdictPartialAccess:
		return 3
	case VerdictNoDNSRecords:
		return 4
	case VerdictDirectOKProxyFail:
		return 5
	default:
		return 1
	}
}

// Verdict holds the final human-readable and machine-readable conclusion.
type Verdict struct {
	Code             VerdictCode `json:"code" yaml:"code"`
	ExitCode         int         `json:"exit_code" yaml:"exit_code"`
	Title            string      `json:"title" yaml:"title"`
	Summary          string      `json:"summary" yaml:"summary"`
	EncryptedDNSNote string      `json:"encrypted_dns_note,omitempty" yaml:"encrypted_dns_note,omitempty"`
	Recommendations  []string    `json:"recommendations,omitempty" yaml:"recommendations,omitempty"`
}

// Analysis holds all Layer-2 analytical conclusions derived purely from Layer-1 data.
type Analysis struct {
	Resolvers              []ResolverAssessment `json:"resolvers" yaml:"resolvers"`
	IPs                    []IPAssessment       `json:"ips" yaml:"ips"`
	Findings               []DPIFinding         `json:"findings,omitempty" yaml:"findings,omitempty"`
	HasDNSSpoofing         bool                 `json:"has_dns_spoofing" yaml:"has_dns_spoofing"`
	HasWorkingDoHOrDoT     bool                 `json:"has_working_doh_or_dot" yaml:"has_working_doh_or_dot"`
	HasBlockedEncryptedDNS bool                 `json:"has_blocked_encrypted_dns" yaml:"has_blocked_encrypted_dns"`
	DirectAnyWorking       bool                 `json:"direct_any_working" yaml:"direct_any_working"`
	DirectAnyTested        bool                 `json:"direct_any_tested" yaml:"direct_any_tested"`
	ProxyAnyWorking        bool                 `json:"proxy_any_working" yaml:"proxy_any_working"`
	ProxyAnyTested         bool                 `json:"proxy_any_tested" yaml:"proxy_any_tested"`
	Verdict                Verdict              `json:"verdict" yaml:"verdict"`
}

// Report is the top-level artifact produced by a single multiquery run.
type Report struct {
	Timestamp     time.Time        `json:"timestamp" yaml:"timestamp"`
	DurationMs    int64            `json:"duration_ms" yaml:"duration_ms"`
	Version       string           `json:"version" yaml:"version"`
	Target        Target           `json:"target" yaml:"target"`
	Environment   DiscoveredEnv    `json:"environment" yaml:"environment"`
	CanaryResults []DNSQueryResult `json:"canary_results,omitempty" yaml:"canary_results,omitempty"`
	DNSResults    []DNSQueryResult `json:"dns_results" yaml:"dns_results"`
	IPPool        []IPPoolEntry    `json:"ip_pool" yaml:"ip_pool"`
	DirectProbes  []ProbeResult    `json:"direct_probes,omitempty" yaml:"direct_probes,omitempty"`
	ProxyProbes   []ProbeResult    `json:"proxy_probes,omitempty" yaml:"proxy_probes,omitempty"`
	Analysis      Analysis         `json:"analysis" yaml:"analysis"`
}
