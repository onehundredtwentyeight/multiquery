package discovery

import (
	"context"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

// Discover inspects the current OS for system DNS, DHCP DNS, and active proxy configuration.
func Discover(ctx context.Context) model.DiscoveredEnv {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	env := model.DiscoveredEnv{
		OS:   runtime.GOOS,
		Arch: runtime.GOARCH,
	}

	sysDNS, sysWarn := discoverSystemDNS(ctx)
	env.SystemDNS = filterValidIPs(sysDNS)
	if sysWarn != "" {
		env.Warnings = append(env.Warnings, sysWarn)
	}

	iface, dhcpDNS, dhcpNote := discoverDHCPDNS(ctx)
	env.Interface = iface
	env.DHCPDNS = filterValidIPs(dhcpDNS)
	env.DHCPNote = dhcpNote

	env.Proxy = discoverProxy(ctx)
	return env
}

// discoverProxy checks environment variables first, then falls back to OS-native proxy settings.
func discoverProxy(ctx context.Context) model.ProxyInfo {
	if p := discoverEnvProxy(); p.Active {
		return p
	}
	return discoverOSProxy(ctx)
}

func discoverEnvProxy() model.ProxyInfo {
	getEnv := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(os.Getenv(k)); v != "" {
				return v
			}
		}
		return ""
	}

	httpP := normalizeProxyURL(getEnv("HTTP_PROXY", "http_proxy"), "http")
	httpsP := normalizeProxyURL(getEnv("HTTPS_PROXY", "https_proxy"), "http")
	allP := normalizeProxyURL(getEnv("ALL_PROXY", "all_proxy"), "socks5")
	noProxy := getEnv("NO_PROXY", "no_proxy")

	info := model.ProxyInfo{
		Source:   "env",
		HTTPURL:  httpP,
		HTTPSURL: httpsP,
	}
	if strings.HasPrefix(strings.ToLower(allP), "socks") {
		info.SOCKSURL = allP
	} else if allP != "" && info.HTTPSURL == "" {
		info.HTTPSURL = allP
	}

	switch {
	case info.HTTPSURL != "":
		info.Effective = info.HTTPSURL
	case info.SOCKSURL != "":
		info.Effective = info.SOCKSURL
	case info.HTTPURL != "":
		info.Effective = info.HTTPURL
	case allP != "":
		info.Effective = allP
	}
	if info.Effective != "" {
		info.Active = true
	}
	if noProxy != "" {
		for _, part := range strings.Split(noProxy, ",") {
			if s := strings.TrimSpace(part); s != "" {
				info.Exceptions = append(info.Exceptions, s)
			}
		}
	}
	return info
}

func normalizeProxyURL(raw, defaultScheme string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		return defaultScheme + "://" + s
	}
	return s
}

// filterValidIPs parses, normalizes, removes unspecified (0.0.0.0, ::), and deduplicates IPs.
func filterValidIPs(raw []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		// Strip IPv6 zone identifier if present.
		if idx := strings.Index(s, "%"); idx != -1 {
			s = s[:idx]
		}
		// Strip port if accidentally present.
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		ip := net.ParseIP(s)
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		canon := ip.String()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out
}

// parseResolvConf extracts nameserver entries from /etc/resolv.conf content.
func parseResolvConf(content string) []string {
	var ips []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			ips = append(ips, fields[1])
		}
	}
	return filterValidIPs(ips)
}

// parseScutilDNS parses macOS `scutil --dns` output and extracts default (non-supplemental, non-mdns, non-scoped) nameservers.
func parseScutilDNS(content string) []string {
	var ips []string
	var inBlock bool
	var blockIPs []string
	var hasDomain, isSupplemental, isMDNS, hasCustomPort bool

	flush := func() {
		if inBlock && !hasDomain && !isSupplemental && !isMDNS && !hasCustomPort {
			ips = append(ips, blockIPs...)
		}
		inBlock = false
		blockIPs = nil
		hasDomain = false
		isSupplemental = false
		isMDNS = false
		hasCustomPort = false
	}

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "DNS configuration (for scoped queries)") {
			flush()
			break
		}
		if strings.HasPrefix(line, "resolver #") {
			flush()
			inBlock = true
			continue
		}
		if !inBlock || line == "" {
			continue
		}
		if strings.HasPrefix(line, "nameserver[") {
			if idx := strings.Index(line, ":"); idx != -1 {
				blockIPs = append(blockIPs, strings.TrimSpace(line[idx+1:]))
			}
		} else if strings.HasPrefix(line, "domain") && strings.Contains(line, ":") {
			hasDomain = true
		} else if strings.HasPrefix(line, "flags") && strings.Contains(line, "Supplemental") {
			isSupplemental = true
		} else if strings.HasPrefix(line, "options") && strings.Contains(line, "mdns") {
			isMDNS = true
		} else if strings.HasPrefix(line, "port") && strings.Contains(line, ":") {
			val := strings.TrimSpace(line[strings.Index(line, ":")+1:])
			if val != "" && val != "53" {
				hasCustomPort = true
			}
		}
	}
	flush()
	return filterValidIPs(ips)
}

// parseIPConfigGetPacket extracts DHCP domain_name_server IPs from macOS `ipconfig getpacket <iface>`.
func parseIPConfigGetPacket(content string) []string {
	var ips []string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "domain_name_server") {
			continue
		}
		idx := strings.Index(line, ":")
		if idx == -1 {
			continue
		}
		val := strings.TrimSpace(line[idx+1:])
		val = strings.Trim(val, "{}")
		for _, part := range strings.Split(val, ",") {
			ips = append(ips, strings.TrimSpace(part))
		}
	}
	return filterValidIPs(ips)
}

// parseScutilProxy parses macOS `scutil --proxy` dictionary output.
func parseScutilProxy(content string) model.ProxyInfo {
	kv := make(map[string]string)
	var exceptions []string
	inExceptions := false

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "ExceptionsList") {
			inExceptions = true
			continue
		}
		if inExceptions {
			if line == "}" {
				inExceptions = false
				continue
			}
			if idx := strings.Index(line, ":"); idx != -1 {
				if val := strings.TrimSpace(line[idx+1:]); val != "" {
					exceptions = append(exceptions, val)
				}
			}
			continue
		}
		if idx := strings.Index(line, ":"); idx != -1 {
			k := strings.TrimSpace(line[:idx])
			v := strings.TrimSpace(line[idx+1:])
			kv[k] = v
		}
	}

	info := model.ProxyInfo{
		Source:     "macos-scutil",
		Exceptions: exceptions,
	}
	if kv["HTTPEnable"] == "1" && kv["HTTPProxy"] != "" && kv["HTTPPort"] != "" {
		info.HTTPURL = "http://" + net.JoinHostPort(kv["HTTPProxy"], kv["HTTPPort"])
	}
	if kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "" && kv["HTTPSPort"] != "" {
		info.HTTPSURL = "http://" + net.JoinHostPort(kv["HTTPSProxy"], kv["HTTPSPort"])
	}
	if kv["SOCKSEnable"] == "1" && kv["SOCKSProxy"] != "" && kv["SOCKSPort"] != "" {
		info.SOCKSURL = "socks5://" + net.JoinHostPort(kv["SOCKSProxy"], kv["SOCKSPort"])
	}

	switch {
	case info.HTTPSURL != "":
		info.Effective = info.HTTPSURL
	case info.SOCKSURL != "":
		info.Effective = info.SOCKSURL
	case info.HTTPURL != "":
		info.Effective = info.HTTPURL
	}
	info.Active = info.Effective != ""
	return info
}

// parseDHClientLeases extracts the most recent `option domain-name-servers` IPs from dhclient lease content.
func parseDHClientLeases(content string) []string {
	var latest []string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "option domain-name-servers") {
			continue
		}
		rest := strings.TrimPrefix(line, "option domain-name-servers")
		rest = strings.TrimSuffix(strings.TrimSpace(rest), ";")
		var current []string
		for _, part := range strings.Split(rest, ",") {
			current = append(current, strings.TrimSpace(part))
		}
		if filtered := filterValidIPs(current); len(filtered) > 0 {
			latest = filtered
		}
	}
	return latest
}

// parseSystemdNetifLease extracts DNS= entries from /run/systemd/netif/leases/* files.
func parseSystemdNetifLease(content string) []string {
	var ips []string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "DNS=") {
			val := strings.TrimPrefix(line, "DNS=")
			ips = append(ips, strings.Fields(val)...)
		}
	}
	return filterValidIPs(ips)
}

// parseResolvectlDNS extracts IP addresses from `resolvectl dns` output.
func parseResolvectlDNS(content string) []string {
	var ips []string
	for _, rawLine := range strings.Split(content, "\n") {
		idx := strings.Index(rawLine, ":")
		if idx == -1 {
			continue
		}
		for _, tok := range strings.Fields(rawLine[idx+1:]) {
			// Strip optional #servername suffix used by systemd-resolved (e.g. 1.1.1.1#cloudflare-dns.com)
			if h := strings.Index(tok, "#"); h != -1 {
				tok = tok[:h]
			}
			ips = append(ips, tok)
		}
	}
	return filterValidIPs(ips)
}

// parseNMCLIDNS extracts IP4.DNS / IP6.DNS entries from `nmcli -t -f IP4.DNS,IP6.DNS dev show`.
func parseNMCLIDNS(content string) []string {
	var ips []string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "IP4.DNS") && !strings.HasPrefix(line, "IP6.DNS") {
			continue
		}
		if idx := strings.Index(line, ":"); idx != -1 {
			val := strings.ReplaceAll(line[idx+1:], `\:`, `:`)
			ips = append(ips, strings.TrimSpace(val))
		}
	}
	return filterValidIPs(ips)
}
