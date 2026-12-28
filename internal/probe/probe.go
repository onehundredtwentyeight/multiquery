package probe

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
	"github.com/onehundredtwentyeight/multiquery/internal/netutil"
)

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// Options configures TCP/TLS/HTTP probing behavior.
type Options struct {
	Timeout           time.Duration
	Method            string
	UserAgent         string
	Headers           map[string]string
	FollowRedirects   bool
	Insecure          bool
	MaxBodyBytes      int64
	SNICheck          bool
	ControlSNI        string
	BlockpagePatterns []string
	Concurrency       int
	CustomRootCAs     *x509.CertPool // Optional custom trust store for unit tests
}

// Prober executes staged direct and proxy connectivity checks.
type Prober struct {
	Opts Options
}

// New creates a Prober with normalized defaults.
func New(opts Options) *Prober {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.Method == "" {
		opts.Method = http.MethodGet
	}
	opts.Method = strings.ToUpper(opts.Method)
	if opts.UserAgent == "" {
		opts.UserAgent = "Mozilla/5.0 (compatible; multiquery/1.0)"
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 65536
	}
	if opts.ControlSNI == "" {
		opts.ControlSNI = "example.com"
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	return &Prober{Opts: opts}
}

// ProbeDirectBatch probes each IP in pool concurrently for the given target and schemes (e.g. ["https"] or ["https", "http"]).
func (p *Prober) ProbeDirectBatch(ctx context.Context, target model.Target, pool []model.IPPoolEntry, schemes []string, maxIPs int) []model.ProbeResult {
	type job struct {
		idx    int
		entry  model.IPPoolEntry
		scheme string
	}

	limit := len(pool)
	if maxIPs > 0 && maxIPs < limit {
		limit = maxIPs
	}

	var jobs []job
	for i := 0; i < limit; i++ {
		e := pool[i]
		if e.IsBogon {
			// Skip active network probing to loopback/unspecified/private bogons by default?
			// Actually record them as untested or skip? We skip probing bogons only if unspecified (0.0.0.0/::),
			// while still letting analyzer flag them clearly.
			if e.IP == "0.0.0.0" || e.IP == "::" {
				continue
			}
		}
		for _, sch := range schemes {
			jobs = append(jobs, job{idx: len(jobs), entry: e, scheme: sch})
		}
	}

	results := make([]model.ProbeResult, len(jobs))
	if len(jobs) == 0 {
		return results
	}

	sem := make(chan struct{}, p.Opts.Concurrency)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			results[j.idx] = p.ProbeDirectIP(ctx, target, j.entry.IP, j.entry.ResolverIDs, j.scheme)
		}(j)
	}
	wg.Wait()
	return results
}

// ProbeDirectIP executes a staged TCP -> TLS -> HTTP probe directly against a specific IP address.
func (p *Prober) ProbeDirectIP(ctx context.Context, target model.Target, ip string, resolverIDs []string, scheme string) model.ProbeResult {
	totalStart := time.Now()
	port := portForScheme(target, scheme)

	res := model.ProbeResult{
		Route:       model.RouteDirect,
		IP:          ip,
		Scheme:      scheme,
		Port:        port,
		ResolverIDs: append([]string(nil), resolverIDs...),
	}

	pctx, cancel := context.WithTimeout(ctx, p.Opts.Timeout)
	defer cancel()

	// --- Stage 1: TCP Connect ---
	res.TCP.Attempted = true
	tcpStart := time.Now()
	dialer := &net.Dialer{Timeout: p.Opts.Timeout}
	rawConn, err := dialer.DialContext(pctx, "tcp", net.JoinHostPort(ip, port))
	res.TCP.RTTMs = time.Since(tcpStart).Milliseconds()
	if err != nil {
		res.TCP.Error = err.Error()
		res.TCP.ErrorKind = netutil.ClassifyError(err, false)
		res.TotalMs = time.Since(totalStart).Milliseconds()
		return res
	}
	res.TCP.OK = true
	defer rawConn.Close()

	var ioConn net.Conn = rawConn

	// --- Stage 2: TLS Handshake (HTTPS only) ---
	if scheme == "https" {
		res.TLS.Attempted = true
		res.TLS.ServerName = target.Host
		tlsStart := time.Now()

		tlsCfg := &tls.Config{
			ServerName:         target.Host,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
			InsecureSkipVerify: true, // We perform explicit x509 verification right below to always capture cert metadata.
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if deadline, ok := pctx.Deadline(); ok {
			_ = tlsConn.SetDeadline(deadline)
		}
		err := tlsConn.HandshakeContext(pctx)
		res.TLS.RTTMs = time.Since(tlsStart).Milliseconds()
		if err != nil {
			res.TLS.Error = err.Error()
			res.TLS.ErrorKind = netutil.ClassifyError(err, true)

			// Optional control SNI check to confirm SNI-based DPI.
			if p.Opts.SNICheck && shouldRunSNICheck(res.TLS.ErrorKind) && !strings.EqualFold(target.Host, p.Opts.ControlSNI) {
				res.SNICheck = p.runControlSNICheck(ctx, ip, port)
			}

			res.TotalMs = time.Since(totalStart).Milliseconds()
			return res
		}

		res.TLS.HandshakeOK = true
		state := tlsConn.ConnectionState()
		populateTLSState(&res.TLS, state, target.Host, p.Opts.CustomRootCAs)
		ioConn = tlsConn

		if !res.TLS.CertValid && !p.Opts.Insecure {
			res.TotalMs = time.Since(totalStart).Milliseconds()
			return res
		}
	}

	// --- Stage 3: HTTP Request over the established connection ---
	p.runHTTPOnConn(pctx, ioConn, target, scheme, port, &res.HTTP)

	res.Reachable = computeReachable(scheme, res.TCP, res.TLS, res.HTTP, p.Opts.Insecure)
	res.TotalMs = time.Since(totalStart).Milliseconds()
	return res
}

// ProbeViaProxy executes an HTTP/HTTPS probe routed through the configured proxy URL.
func (p *Prober) ProbeViaProxy(ctx context.Context, target model.Target, proxyURL string, scheme string) model.ProbeResult {
	totalStart := time.Now()
	port := portForScheme(target, scheme)
	probeURL := buildURLForScheme(target, scheme, port)

	res := model.ProbeResult{
		Route:    model.RouteProxy,
		ProxyURL: proxyURL,
		Scheme:   scheme,
		Port:     port,
	}

	pctx, cancel := context.WithTimeout(ctx, p.Opts.Timeout)
	defer cancel()

	var capturedState *tls.ConnectionState
	var tlsMu sync.Mutex

	tlsCfg := &tls.Config{
		ServerName:         target.Host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Verified manually inside VerifyConnection so cert metadata is always captured.
		VerifyConnection: func(cs tls.ConnectionState) error {
			tlsMu.Lock()
			copied := cs
			capturedState = &copied
			tlsMu.Unlock()

			if p.Opts.Insecure {
				return nil
			}
			return verifyCertChain(cs, target.Host, p.Opts.CustomRootCAs)
		},
	}

	tr, err := netutil.NewProxyHTTPTransport(proxyURL, p.Opts.Timeout, tlsCfg)
	if err != nil {
		res.HTTP.Attempted = true
		res.HTTP.URL = probeURL
		res.HTTP.Error = err.Error()
		res.HTTP.ErrorKind = model.ErrProxyFailed
		res.TotalMs = time.Since(totalStart).Milliseconds()
		return res
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   p.Opts.Timeout,
	}
	if !p.Opts.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	req, err := http.NewRequestWithContext(pctx, p.Opts.Method, probeURL, nil)
	if err != nil {
		res.HTTP.Attempted = true
		res.HTTP.URL = probeURL
		res.HTTP.Error = err.Error()
		res.HTTP.ErrorKind = model.ErrHTTPFailed
		res.TotalMs = time.Since(totalStart).Milliseconds()
		return res
	}
	req.Header.Set("User-Agent", p.Opts.UserAgent)
	for k, v := range p.Opts.Headers {
		req.Header.Set(k, v)
	}

	res.TCP.Attempted = true
	if scheme == "https" {
		res.TLS.Attempted = true
		res.TLS.ServerName = target.Host
	}
	res.HTTP.Attempted = true
	res.HTTP.Method = p.Opts.Method
	res.HTTP.URL = probeURL

	httpStart := time.Now()
	resp, err := client.Do(req)
	ttfb := time.Since(httpStart).Milliseconds()

	tlsMu.Lock()
	cs := capturedState
	tlsMu.Unlock()
	if cs != nil {
		res.TCP.OK = true
		res.TLS.HandshakeOK = true
		populateTLSState(&res.TLS, *cs, target.Host, p.Opts.CustomRootCAs)
	}

	if err != nil {
		kind := netutil.ClassifyError(err, scheme == "https" && cs == nil)
		if cs != nil && !res.TLS.CertValid {
			res.TLS.Error = res.TLS.CertError
			res.TLS.ErrorKind = res.TLS.CertErrorKind
		} else {
			res.HTTP.Error = err.Error()
			res.HTTP.ErrorKind = kind
		}
		res.TotalMs = time.Since(totalStart).Milliseconds()
		return res
	}
	defer resp.Body.Close()

	res.TCP.OK = true
	res.HTTP.TTFBMs = ttfb
	p.readHTTPResponse(resp, httpStart, &res.HTTP)
	res.Reachable = computeReachable(scheme, res.TCP, res.TLS, res.HTTP, p.Opts.Insecure)
	res.TotalMs = time.Since(totalStart).Milliseconds()
	return res
}

func (p *Prober) runHTTPOnConn(ctx context.Context, conn net.Conn, target model.Target, scheme, port string, out *model.HTTPStageResult) {
	out.Attempted = true
	out.Method = p.Opts.Method
	out.URL = buildURLForScheme(target, scheme, port)

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	req, err := http.NewRequestWithContext(ctx, p.Opts.Method, out.URL, nil)
	if err != nil {
		out.Error = err.Error()
		out.ErrorKind = model.ErrHTTPFailed
		return
	}
	req.Host = hostHeaderValue(target, scheme, port)
	req.Header.Set("User-Agent", p.Opts.UserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Connection", "close")
	for k, v := range p.Opts.Headers {
		req.Header.Set(k, v)
	}

	start := time.Now()
	if err := req.Write(conn); err != nil {
		out.Error = err.Error()
		out.ErrorKind = netutil.ClassifyError(err, false)
		return
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	out.TTFBMs = time.Since(start).Milliseconds()
	if err != nil {
		out.Error = err.Error()
		out.ErrorKind = netutil.ClassifyError(err, false)
		return
	}
	defer resp.Body.Close()

	p.readHTTPResponse(resp, start, out)
}

func (p *Prober) readHTTPResponse(resp *http.Response, start time.Time, out *model.HTTPStageResult) {
	out.OK = true
	out.StatusCode = resp.StatusCode
	out.StatusText = resp.Status
	out.Proto = resp.Proto
	out.Location = resp.Header.Get("Location")
	out.ServerHeader = resp.Header.Get("Server")
	out.ContentType = resp.Header.Get("Content-Type")

	hdrs := make(map[string]string)
	for _, key := range []string{"Location", "Server", "Content-Type", "CF-Ray", "Via", "X-Cache"} {
		if v := resp.Header.Get(key); v != "" {
			hdrs[key] = v
		}
	}
	if len(hdrs) > 0 {
		out.Headers = hdrs
	}

	if p.Opts.Method != http.MethodHead {
		limit := p.Opts.MaxBodyBytes + 1
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, limit))
		if int64(len(data)) > p.Opts.MaxBodyBytes {
			out.BodyTruncated = true
			data = data[:p.Opts.MaxBodyBytes]
		}
		out.BytesRead = int64(len(data))
		if len(data) > 0 {
			sum := sha256.Sum256(data)
			out.BodySHA256 = hex.EncodeToString(sum[:])[:16]
			if m := titleRe.FindSubmatch(data); len(m) > 1 {
				title := strings.TrimSpace(string(m[1]))
				title = strings.Join(strings.Fields(title), " ")
				if len(title) > 120 {
					title = title[:120] + "..."
				}
				out.Title = title
			}
		}
		if readErr != nil {
			out.BodyReadErr = readErr.Error()
			kind := netutil.ClassifyError(readErr, false)
			if kind == model.ErrConnReset || kind == model.ErrTimeout || kind == model.ErrEOF {
				out.BodyReadErrKind = model.ErrMidstreamCut
			} else {
				out.BodyReadErrKind = kind
			}
		}
		out.BlockpageMatched = matchBlockpage(out.Location, out.Title, string(data), p.Opts.BlockpagePatterns)
	} else {
		out.BlockpageMatched = matchBlockpage(out.Location, "", "", p.Opts.BlockpagePatterns)
	}

	out.TotalMs = time.Since(start).Milliseconds()
}

func (p *Prober) runControlSNICheck(ctx context.Context, ip, port string) model.SNICheckResult {
	res := model.SNICheckResult{
		Attempted:  true,
		ControlSNI: p.Opts.ControlSNI,
	}
	sctx, cancel := context.WithTimeout(ctx, minDuration(p.Opts.Timeout, 3*time.Second))
	defer cancel()

	rawConn, err := (&net.Dialer{Timeout: minDuration(p.Opts.Timeout, 3*time.Second)}).DialContext(sctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		res.Error = err.Error()
		res.ErrorKind = netutil.ClassifyError(err, false)
		return res
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         p.Opts.ControlSNI,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	})
	if deadline, ok := sctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	}
	if err := tlsConn.HandshakeContext(sctx); err != nil {
		res.Error = err.Error()
		res.ErrorKind = netutil.ClassifyError(err, true)
		// Even a TLS alert (e.g. unrecognized_name) proves the server responded rather than DPI dropping packets!
		if res.ErrorKind == model.ErrTLSAlert {
			res.ServerResponded = true
		}
		return res
	}
	res.ServerResponded = true
	return res
}

func shouldRunSNICheck(kind model.ErrorKind) bool {
	return kind == model.ErrTLSRST || kind == model.ErrTLSTimeout || kind == model.ErrEOF
}

func populateTLSState(out *model.TLSStageResult, state tls.ConnectionState, host string, customRoots *x509.CertPool) {
	out.Version = tlsVersionString(state.Version)
	out.ALPN = state.NegotiatedProtocol
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		out.SubjectCN = leaf.Subject.CommonName
		out.IssuerCN = leaf.Issuer.CommonName
		if len(leaf.Issuer.Organization) > 0 {
			out.IssuerOrg = leaf.Issuer.Organization[0]
		}
		if len(leaf.DNSNames) > 0 {
			maxSANs := len(leaf.DNSNames)
			if maxSANs > 8 {
				maxSANs = 8
			}
			out.SANs = append([]string(nil), leaf.DNSNames[:maxSANs]...)
		}
	}

	if err := verifyCertChain(state, host, customRoots); err != nil {
		out.CertValid = false
		out.CertError = err.Error()
		out.CertErrorKind = netutil.ClassifyError(err, true)
	} else {
		out.CertValid = true
	}
}

func verifyCertChain(state tls.ConnectionState, host string, customRoots *x509.CertPool) error {
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("no peer certificates presented")
	}
	intermediates := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	opts := x509.VerifyOptions{
		DNSName:       host,
		Intermediates: intermediates,
		Roots:         customRoots,
	}
	_, err := state.PeerCertificates[0].Verify(opts)
	return err
}

func computeReachable(scheme string, tcp model.TCPStageResult, tlsRes model.TLSStageResult, httpRes model.HTTPStageResult, insecure bool) bool {
	if !tcp.OK || !httpRes.OK {
		return false
	}
	if scheme == "https" {
		if !tlsRes.HandshakeOK || (!tlsRes.CertValid && !insecure) {
			return false
		}
	}
	if httpRes.BlockpageMatched != "" || httpRes.BodyReadErr != "" {
		return false
	}
	if httpRes.StatusCode == 451 {
		return false
	}
	return true
}

func matchBlockpage(location, title, body string, patterns []string) string {
	if len(patterns) == 0 {
		return ""
	}
	haystack := strings.ToLower(location + "\n" + title + "\n" + body)
	for _, pat := range patterns {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p != "" && strings.Contains(haystack, p) {
			return pat
		}
	}
	return ""
}

func portForScheme(t model.Target, scheme string) string {
	if t.ExplicitPort && t.Scheme == scheme {
		return t.Port
	}
	if scheme == "http" {
		return "80"
	}
	return "443"
}

func hostHeaderValue(t model.Target, scheme, port string) string {
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		return t.Host
	}
	return net.JoinHostPort(t.Host, port)
}

func buildURLForScheme(t model.Target, scheme, port string) string {
	return fmt.Sprintf("%s://%s%s", scheme, hostHeaderValue(t, scheme, port), t.Path)
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
