package target

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/idna"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

// Parse parses a domain name or URL (e.g. "example.com", "example.com/linkfile", "https://example.com:8443/path?a=1").
func Parse(raw string, defaultScheme string) (model.Target, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return model.Target{}, fmt.Errorf("empty target")
	}
	if defaultScheme == "" {
		defaultScheme = "https"
	}

	explicitHTTP := false
	hasScheme := strings.Contains(trimmed, "://")
	toParse := trimmed
	if !hasScheme {
		toParse = defaultScheme + "://" + trimmed
	} else {
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "http://") {
			explicitHTTP = true
		}
	}

	u, err := url.Parse(toParse)
	if err != nil {
		return model.Target{}, fmt.Errorf("invalid target %q: %w", raw, err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return model.Target{}, fmt.Errorf("unsupported scheme %q (only http and https are supported)", scheme)
	}

	displayHost := strings.TrimSuffix(u.Hostname(), ".")
	if displayHost == "" {
		return model.Target{}, fmt.Errorf("target %q does not contain a valid hostname", raw)
	}

	// Reject raw IP addresses if someone passes a literal IP? Actually allow literal IP if needed,
	// or convert domain with IDNA. net.ParseIP check avoids IDNA on IPv6.
	asciiHost := displayHost
	if net.ParseIP(displayHost) == nil {
		converted, err := idna.Lookup.ToASCII(displayHost)
		if err != nil {
			return model.Target{}, fmt.Errorf("invalid hostname %q: %w", displayHost, err)
		}
		asciiHost = strings.ToLower(converted)
	}

	port := u.Port()
	explicitPort := port != ""
	if port == "" {
		if scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}

	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}

	hostPort := asciiHost
	if explicitPort {
		hostPort = net.JoinHostPort(asciiHost, port)
	}
	normalizedURL := fmt.Sprintf("%s://%s%s", scheme, hostPort, path)

	return model.Target{
		Raw:          trimmed,
		Host:         asciiHost,
		DisplayHost:  displayHost,
		Scheme:       scheme,
		Port:         port,
		Path:         path,
		URL:          normalizedURL,
		ExplicitPort: explicitPort,
		ExplicitHTTP: explicitHTTP,
	}, nil
}
