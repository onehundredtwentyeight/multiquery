package netutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

var bogonPrefixes = []struct {
	prefix netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "unspecified/sinkhole"},
	{netip.MustParsePrefix("10.0.0.0/8"), "rfc1918 private"},
	{netip.MustParsePrefix("100.64.0.0/10"), "cgnat"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback/sinkhole"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local"},
	{netip.MustParsePrefix("172.16.0.0/12"), "rfc1918 private"},
	{netip.MustParsePrefix("192.0.0.0/24"), "ietf protocol"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation (TEST-NET-1)"},
	{netip.MustParsePrefix("192.168.0.0/16"), "rfc1918 private"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation (TEST-NET-2)"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation (TEST-NET-3)"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved"},
	{netip.MustParsePrefix("::/128"), "ipv6 unspecified/sinkhole"},
	{netip.MustParsePrefix("::1/128"), "ipv6 loopback/sinkhole"},
	{netip.MustParsePrefix("fc00::/7"), "ipv6 unique-local"},
	{netip.MustParsePrefix("fe80::/10"), "ipv6 link-local"},
	{netip.MustParsePrefix("2001:db8::/32"), "ipv6 documentation"},
	{netip.MustParsePrefix("ff00::/8"), "ipv6 multicast"},
}

// IsBogonIP returns true if the IP is private, loopback, unspecified, link-local, or reserved.
func IsBogonIP(ipStr string) (bool, string) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return true, "invalid IP"
	}
	addr = addr.Unmap()
	for _, b := range bogonPrefixes {
		if b.prefix.Contains(addr) {
			return true, b.reason
		}
	}
	return false, ""
}

// ClassifyError maps a Go network/TLS/HTTP error into a structured ErrorKind.
func ClassifyError(err error, inTLS bool) model.ErrorKind {
	if err == nil {
		return model.ErrNone
	}

	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return model.ErrTLSCertMismatch
	}
	var unkAuthErr x509.UnknownAuthorityError
	if errors.As(err, &unkAuthErr) {
		return model.ErrTLSCertUntrusted
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		if certInvalid.Reason == x509.Expired {
			return model.ErrTLSCertExpired
		}
		return model.ErrTLSCertUntrusted
	}

	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return model.ErrTLSAlert
	}

	if errors.Is(err, context.DeadlineExceeded) {
		if inTLS {
			return model.ErrTLSTimeout
		}
		return model.ErrTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		if inTLS {
			return model.ErrTLSTimeout
		}
		return model.ErrTimeout
	}

	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) {
		if inTLS {
			return model.ErrTLSRST
		}
		return model.ErrConnReset
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return model.ErrConnRefused
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return model.ErrNoRoute
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		if inTLS {
			return model.ErrTLSRST
		}
		return model.ErrEOF
	}

	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "connection was aborted") ||
		strings.Contains(msg, "software caused connection abort") ||
		strings.Contains(msg, "broken pipe"):
		if inTLS {
			return model.ErrTLSRST
		}
		return model.ErrConnReset
	case strings.Contains(msg, "connection refused"):
		return model.ErrConnRefused
	case strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "deadline exceeded") || strings.Contains(msg, "timed out"):
		if inTLS {
			return model.ErrTLSTimeout
		}
		return model.ErrTimeout
	case strings.Contains(msg, "no route to host") || strings.Contains(msg, "network is unreachable"):
		return model.ErrNoRoute
	case strings.Contains(msg, "remote error: tls:") || strings.Contains(msg, "tls: alert"):
		return model.ErrTLSAlert
	case strings.Contains(msg, "x509:") && strings.Contains(msg, "valid for"):
		return model.ErrTLSCertMismatch
	case strings.Contains(msg, "x509:") && strings.Contains(msg, "unknown authority"):
		return model.ErrTLSCertUntrusted
	case strings.Contains(msg, "eof"):
		if inTLS {
			return model.ErrTLSRST
		}
		return model.ErrEOF
	case inTLS:
		return model.ErrTLSHandshake
	default:
		return model.ErrUnknown
	}
}

// NewProxyHTTPTransport builds an *http.Transport configured to route through an HTTP, HTTPS, or SOCKS5 proxy.
func NewProxyHTTPTransport(rawProxyURL string, timeout time.Duration, tlsCfg *tls.Config) (*http.Transport, error) {
	u, err := url.Parse(rawProxyURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", rawProxyURL, err)
	}
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https":
		tr.Proxy = http.ProxyURL(u)
		tr.DialContext = (&net.Dialer{Timeout: timeout}).DialContext
	case "socks5", "socks5h":
		var auth *xproxy.Auth
		if u.User != nil {
			pwd, _ := u.User.Password()
			auth = &xproxy.Auth{
				User:     u.User.Username(),
				Password: pwd,
			}
		}
		dialer, err := xproxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: timeout})
		if err != nil {
			return nil, fmt.Errorf("socks5 dialer init failed: %w", err)
		}
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if cd, ok := dialer.(xproxy.ContextDialer); ok {
				return cd.DialContext(ctx, network, addr)
			}
			type res struct {
				c   net.Conn
				err error
			}
			ch := make(chan res, 1)
			go func() {
				c, e := dialer.Dial(network, addr)
				ch <- res{c, e}
			}()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case r := <-ch:
				return r.c, r.err
			}
		}
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	return tr, nil
}
