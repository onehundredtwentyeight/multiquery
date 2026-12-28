//go:build darwin

package discovery

import (
	"context"
	"os"
	"os/exec"
	"strings"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

func darwinCmd(ctx context.Context, name, fallbackAbs string, args ...string) *exec.Cmd {
	if p, err := exec.LookPath(name); err == nil {
		return exec.CommandContext(ctx, p, args...)
	}
	return exec.CommandContext(ctx, fallbackAbs, args...)
}

func discoverSystemDNS(ctx context.Context) ([]string, string) {
	if out, err := darwinCmd(ctx, "scutil", "/usr/sbin/scutil", "--dns").Output(); err == nil {
		if ips := parseScutilDNS(string(out)); len(ips) > 0 {
			return ips, ""
		}
	}
	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		if ips := parseResolvConf(string(data)); len(ips) > 0 {
			return ips, ""
		}
	}
	return nil, "could not discover macOS system DNS"
}

func discoverDHCPDNS(ctx context.Context) (string, []string, string) {
	iface := defaultInterfaceDarwin(ctx)
	candidates := []string{}
	if iface != "" {
		candidates = append(candidates, iface)
	}
	for _, fb := range []string{"en0", "en1"} {
		if fb != iface {
			candidates = append(candidates, fb)
		}
	}

	for _, dev := range candidates {
		out, err := darwinCmd(ctx, "ipconfig", "/usr/sbin/ipconfig", "getpacket", dev).Output()
		if err != nil {
			continue
		}
		ips := parseIPConfigGetPacket(string(out))
		if len(ips) > 0 {
			return dev, ips, "ipconfig getpacket " + dev
		}
	}
	return iface, nil, "no DHCP lease DNS found"
}

func defaultInterfaceDarwin(ctx context.Context) string {
	out, err := darwinCmd(ctx, "route", "/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	return ""
}

func discoverOSProxy(ctx context.Context) model.ProxyInfo {
	out, err := darwinCmd(ctx, "scutil", "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return model.ProxyInfo{}
	}
	return parseScutilProxy(string(out))
}
