package dnsclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
	"github.com/onehundredtwentyeight/multiquery/internal/netutil"
)

// Client executes DNS queries across Plain (UDP/TCP), DoT, and DoH resolvers.
type Client struct {
	Timeout            time.Duration
	ProxyURL           string
	InsecureSkipVerify bool // Only used in tests with self-signed mock TLS servers
}

// New creates a DNS client with the given per-query timeout and optional proxy URL.
func New(timeout time.Duration, proxyURL string) *Client {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &Client{
		Timeout:  timeout,
		ProxyURL: proxyURL,
	}
}

// Query executes a single DNS query for domain and qtype (e.g. "A", "AAAA", "CNAME").
func (c *Client) Query(ctx context.Context, spec model.ResolverSpec, domain string, qtype string) model.DNSQueryResult {
	start := time.Now()
	qtypeUpper := strings.ToUpper(strings.TrimSpace(qtype))
	if qtypeUpper == "" {
		qtypeUpper = "A"
	}

	res := model.DNSQueryResult{
		Resolver: spec,
		Domain:   domain,
		QType:    qtypeUpper,
	}

	qt, ok := dns.StringToType[qtypeUpper]
	if !ok {
		res.Error = fmt.Sprintf("unsupported DNS record type %q", qtypeUpper)
		res.ErrorKind = model.ErrUnknown
		return res
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), qt)
	msg.RecursionDesired = true
	msg.SetEdns0(4096, false)

	var (
		reply   *dns.Msg
		usedTCP bool
		err     error
		inTLS   bool
	)

	qctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	switch spec.Protocol {
	case model.ProtoPlain:
		reply, usedTCP, err = c.queryPlain(qctx, spec, msg)
	case model.ProtoDoT:
		inTLS = true
		usedTCP = true
		reply, err = c.queryDoT(qctx, spec, msg)
	case model.ProtoDoH:
		inTLS = true
		usedTCP = true
		reply, err = c.queryDoH(qctx, spec, msg)
	default:
		err = fmt.Errorf("unsupported protocol %q", spec.Protocol)
	}

	res.RTTMs = time.Since(start).Milliseconds()
	res.UsedTCP = usedTCP

	if err != nil {
		res.Error = err.Error()
		res.ErrorKind = netutil.ClassifyError(err, inTLS)
		return res
	}
	if reply == nil {
		res.Error = "empty DNS response"
		res.ErrorKind = model.ErrUnknown
		return res
	}

	extractDNSReply(reply, &res)
	return res
}

// QueryBatch executes DNS queries concurrently across multiple resolvers and qtypes, preserving deterministic order.
func (c *Client) QueryBatch(ctx context.Context, specs []model.ResolverSpec, domains []string, qtypes []string, concurrency int) []model.DNSQueryResult {
	type job struct {
		idx    int
		spec   model.ResolverSpec
		domain string
		qtype  string
	}

	var jobs []job
	for _, spec := range specs {
		for _, d := range domains {
			for _, qt := range qtypes {
				jobs = append(jobs, job{
					idx:    len(jobs),
					spec:   spec,
					domain: d,
					qtype:  qt,
				})
			}
		}
	}

	results := make([]model.DNSQueryResult, len(jobs))
	if len(jobs) == 0 {
		return results
	}
	if concurrency <= 0 {
		concurrency = 16
	}

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			results[j.idx] = c.Query(ctx, j.spec, j.domain, j.qtype)
		}(j)
	}
	wg.Wait()
	return results
}

func (c *Client) queryPlain(ctx context.Context, spec model.ResolverSpec, msg *dns.Msg) (*dns.Msg, bool, error) {
	addr := spec.Address
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
	}

	netType := "udp"
	if spec.UseTCP {
		netType = "tcp"
	}

	dc := &dns.Client{
		Net:     netType,
		Timeout: c.Timeout,
	}
	reply, _, err := dc.ExchangeContext(ctx, msg, addr)
	if err != nil {
		return nil, spec.UseTCP, err
	}
	// Automatic fallback to TCP if UDP response was truncated.
	if reply != nil && reply.Truncated && !spec.UseTCP {
		tcpClient := &dns.Client{
			Net:     "tcp",
			Timeout: c.Timeout,
		}
		tcpReply, _, tcpErr := tcpClient.ExchangeContext(ctx, msg, addr)
		if tcpErr == nil {
			return tcpReply, true, nil
		}
	}
	return reply, spec.UseTCP, nil
}

func (c *Client) queryDoT(ctx context.Context, spec model.ResolverSpec, msg *dns.Msg) (*dns.Msg, error) {
	addr := spec.Address
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
		port = "853"
		addr = net.JoinHostPort(host, port)
	}
	serverName := spec.ServerName
	if serverName == "" {
		serverName = host
	}

	tlsCfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: c.InsecureSkipVerify,
	}

	// Build candidate dial addresses: bootstrap IPs first (to avoid relying on potentially poisoned system DNS).
	targets := bootstrapTargets(spec.BootstrapIPs, port, addr)
	var lastErr error
	for _, targetAddr := range targets {
		dialer := &net.Dialer{Timeout: c.Timeout}
		rawConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			lastErr = err
			continue
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if deadline, ok := ctx.Deadline(); ok {
			_ = tlsConn.SetDeadline(deadline)
		}
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = tlsConn.Close()
			lastErr = err
			continue
		}

		dc := &dns.Client{Net: "tcp-tls", Timeout: c.Timeout}
		co := &dns.Conn{Conn: tlsConn}
		reply, _, err := dc.ExchangeWithConnContext(ctx, msg, co)
		_ = co.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return reply, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no DoT dial targets available")
	}
	return nil, lastErr
}

func (c *Client) queryDoH(ctx context.Context, spec model.ResolverSpec, msg *dns.Msg) (*dns.Msg, error) {
	wire, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack dns message: %w", err)
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: c.InsecureSkipVerify,
	}
	if spec.ServerName != "" {
		tlsCfg.ServerName = spec.ServerName
	}

	var tr *http.Transport
	if spec.Route == model.RouteProxy && c.ProxyURL != "" {
		tr, err = netutil.NewProxyHTTPTransport(c.ProxyURL, c.Timeout, tlsCfg)
		if err != nil {
			return nil, err
		}
	} else {
		dialer := &net.Dialer{Timeout: c.Timeout}
		tr = &http.Transport{
			Proxy:                 nil, // Explicitly direct (bypass env proxy)
			TLSClientConfig:       tlsCfg,
			TLSHandshakeTimeout:   c.Timeout,
			ResponseHeaderTimeout: c.Timeout,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     true,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				_, port, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					port = "443"
				}
				targets := bootstrapTargets(spec.BootstrapIPs, port, addr)
				var lastDialErr error
				for _, t := range targets {
					conn, dialErr := dialer.DialContext(dctx, network, t)
					if dialErr == nil {
						return conn, nil
					}
					lastDialErr = dialErr
				}
				return nil, lastDialErr
			},
		}
	}
	defer tr.CloseIdleConnections()

	httpClient := &http.Client{
		Transport: tr,
		Timeout:   c.Timeout,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, spec.Address, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	reply := new(dns.Msg)
	if err := reply.Unpack(body); err != nil {
		return nil, fmt.Errorf("unpack DoH reply: %w", err)
	}
	return reply, nil
}

func bootstrapTargets(bootstrapIPs []string, port, fallbackAddr string) []string {
	var targets []string
	seen := make(map[string]bool)
	for _, ip := range bootstrapIPs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		target := net.JoinHostPort(ip, port)
		if !seen[target] {
			seen[target] = true
			targets = append(targets, target)
		}
	}
	if fallbackAddr != "" && !seen[fallbackAddr] {
		targets = append(targets, fallbackAddr)
	}
	return targets
}

func extractDNSReply(reply *dns.Msg, res *model.DNSQueryResult) {
	res.RCode = dns.RcodeToString[reply.Rcode]
	if res.RCode == "" {
		res.RCode = fmt.Sprintf("RCODE_%d", reply.Rcode)
	}
	res.AD = reply.AuthenticatedData
	res.Truncated = reply.Truncated

	var minTTL uint32
	ipSeen := make(map[string]bool)
	cnameSeen := make(map[string]bool)

	for _, rr := range reply.Answer {
		ttl := rr.Header().Ttl
		if minTTL == 0 || (ttl > 0 && ttl < minTTL) {
			minTTL = ttl
		}
		switch v := rr.(type) {
		case *dns.A:
			ip := v.A.String()
			if !ipSeen[ip] {
				ipSeen[ip] = true
				res.IPs = append(res.IPs, ip)
			}
		case *dns.AAAA:
			ip := v.AAAA.String()
			if !ipSeen[ip] {
				ipSeen[ip] = true
				res.IPs = append(res.IPs, ip)
			}
		case *dns.CNAME:
			cn := strings.TrimSuffix(v.Target, ".")
			if !cnameSeen[cn] {
				cnameSeen[cn] = true
				res.CNAMEs = append(res.CNAMEs, cn)
			}
		}
	}
	res.MinTTL = minTTL
}

// BuildIPPool deduplicates all returned IPs across DNS results and tracks which resolvers/protocols returned each IP.
func BuildIPPool(results []model.DNSQueryResult) []model.IPPoolEntry {
	type acc struct {
		entry    model.IPPoolEntry
		resSeen  map[string]bool
		protSeen map[string]bool
	}
	m := make(map[string]*acc)
	var order []string

	for _, r := range results {
		if r.Error != "" {
			continue
		}
		for _, ip := range r.IPs {
			a, ok := m[ip]
			if !ok {
				family := "ipv4"
				if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
					family = "ipv6"
				}
				isBogon, reason := netutil.IsBogonIP(ip)
				a = &acc{
					entry: model.IPPoolEntry{
						IP:          ip,
						Family:      family,
						IsBogon:     isBogon,
						BogonReason: reason,
					},
					resSeen:  make(map[string]bool),
					protSeen: make(map[string]bool),
				}
				m[ip] = a
				order = append(order, ip)
			}
			if !a.resSeen[r.Resolver.ID] {
				a.resSeen[r.Resolver.ID] = true
				a.entry.ResolverIDs = append(a.entry.ResolverIDs, r.Resolver.ID)
			}
			proto := string(r.Resolver.Protocol)
			if !a.protSeen[proto] {
				a.protSeen[proto] = true
				a.entry.Protocols = append(a.entry.Protocols, proto)
			}
		}
	}

	pool := make([]model.IPPoolEntry, 0, len(order))
	for _, ip := range order {
		e := m[ip].entry
		sort.Strings(e.Protocols)
		pool = append(pool, e)
	}
	// Prioritize non-bogon IPs and IPs seen by more resolvers (especially encrypted DNS).
	sort.SliceStable(pool, func(i, j int) bool {
		if pool[i].IsBogon != pool[j].IsBogon {
			return !pool[i].IsBogon
		}
		return len(pool[i].ResolverIDs) > len(pool[j].ResolverIDs)
	})
	return pool
}
