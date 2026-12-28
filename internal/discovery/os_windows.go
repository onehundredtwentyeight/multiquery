//go:build windows

package discovery

import (
	"context"
	"os/exec"
	"strings"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

func discoverSystemDNS(ctx context.Context) ([]string, string) {
	out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command",
		"(Get-DnsClientServerAddress | Where-Object {$_.ServerAddresses.Count -gt 0}).ServerAddresses").Output()
	if err == nil {
		if ips := filterValidIPs(strings.Fields(string(out))); len(ips) > 0 {
			return ips, ""
		}
	}
	// Fallback: registry NameServer + DhcpNameServer
	_, dhcp, _ := discoverDHCPDNS(ctx)
	if len(dhcp) > 0 {
		return dhcp, ""
	}
	return nil, "could not discover Windows system DNS"
}

func discoverDHCPDNS(ctx context.Context) (string, []string, string) {
	out, err := exec.CommandContext(ctx, "reg", "query",
		`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`, "/s", "/v", "DhcpNameServer").Output()
	if err != nil {
		return "", nil, "no DHCP DNS found in Windows registry"
	}
	var raw []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "DhcpNameServer") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 3 {
			for _, tok := range fields[2:] {
				for _, p := range strings.Split(tok, ",") {
					raw = append(raw, strings.TrimSpace(p))
				}
			}
		}
	}
	ips := filterValidIPs(raw)
	if len(ips) == 0 {
		return "", nil, "no DHCP DNS found in Windows registry"
	}
	return "", ips, "windows registry DhcpNameServer"
}

func discoverOSProxy(ctx context.Context) model.ProxyInfo {
	key := `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	enableOut, err := exec.CommandContext(ctx, "reg", "query", key, "/v", "ProxyEnable").Output()
	if err != nil || !strings.Contains(string(enableOut), "0x1") {
		return model.ProxyInfo{}
	}
	srvOut, err := exec.CommandContext(ctx, "reg", "query", key, "/v", "ProxyServer").Output()
	if err != nil {
		return model.ProxyInfo{}
	}
	var server string
	for _, line := range strings.Split(string(srvOut), "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "ProxyServer") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				server = fields[len(fields)-1]
			}
		}
	}
	if server == "" {
		return model.ProxyInfo{}
	}

	info := model.ProxyInfo{Source: "windows-registry"}
	if strings.Contains(server, "=") {
		for _, part := range strings.Split(server, ";") {
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				continue
			}
			k, v := strings.ToLower(strings.TrimSpace(kv[0])), strings.TrimSpace(kv[1])
			switch k {
			case "http":
				info.HTTPURL = normalizeProxyURL(v, "http")
			case "https":
				info.HTTPSURL = normalizeProxyURL(v, "http")
			case "socks":
				info.SOCKSURL = normalizeProxyURL(v, "socks5")
			}
		}
	} else {
		info.HTTPURL = normalizeProxyURL(server, "http")
		info.HTTPSURL = normalizeProxyURL(server, "http")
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
