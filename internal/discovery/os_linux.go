//go:build linux

package discovery

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

func discoverSystemDNS(ctx context.Context) ([]string, string) {
	var ips []string
	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		ips = parseResolvConf(string(data))
	}
	// If systemd-resolved stub (127.0.0.53) is used, try to also inspect resolvectl.
	if len(ips) == 0 {
		if out, err := exec.CommandContext(ctx, "resolvectl", "dns").Output(); err == nil {
			ips = parseResolvectlDNS(string(out))
		}
	}
	if len(ips) == 0 {
		return nil, "could not discover Linux system DNS"
	}
	return ips, ""
}

func discoverDHCPDNS(ctx context.Context) (string, []string, string) {
	iface := defaultInterfaceLinux(ctx)

	// 1. NetworkManager (nmcli)
	if out, err := exec.CommandContext(ctx, "nmcli", "-t", "-f", "IP4.DNS,IP6.DNS", "dev", "show").Output(); err == nil {
		if ips := parseNMCLIDNS(string(out)); len(ips) > 0 {
			return iface, ips, "nmcli"
		}
	}

	// 2. systemd-networkd lease files
	if files, err := filepath.Glob("/run/systemd/netif/leases/*"); err == nil {
		var collected []string
		for _, f := range files {
			if data, err := os.ReadFile(f); err == nil {
				collected = append(collected, parseSystemdNetifLease(string(data))...)
			}
		}
		if ips := filterValidIPs(collected); len(ips) > 0 {
			return iface, ips, "systemd-networkd lease"
		}
	}

	// 3. dhclient lease files
	leaseGlobs := []string{
		"/var/lib/dhcp/dhclient*.leases",
		"/var/lib/dhclient/dhclient*.leases",
		"/var/lib/NetworkManager/dhclient*.lease",
	}
	for _, g := range leaseGlobs {
		files, err := filepath.Glob(g)
		if err != nil {
			continue
		}
		for _, f := range files {
			if data, err := os.ReadFile(f); err == nil {
				if ips := parseDHClientLeases(string(data)); len(ips) > 0 {
					return iface, ips, filepath.Base(f)
				}
			}
		}
	}

	// 4. resolvectl dns fallback (often reflects DHCP-provided DNS on Ubuntu/Fedora)
	if out, err := exec.CommandContext(ctx, "resolvectl", "dns").Output(); err == nil {
		if ips := parseResolvectlDNS(string(out)); len(ips) > 0 {
			return iface, ips, "resolvectl"
		}
	}

	return iface, nil, "no DHCP lease DNS found"
}

func defaultInterfaceLinux(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "ip", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "dev" {
			return fields[i+1]
		}
	}
	return ""
}

func discoverOSProxy(ctx context.Context) model.ProxyInfo {
	// Fallback to GNOME gsettings if available.
	modeOut, err := exec.CommandContext(ctx, "gsettings", "get", "org.gnome.system.proxy", "mode").Output()
	if err != nil || strings.Trim(strings.TrimSpace(string(modeOut)), "'\"") != "manual" {
		return model.ProxyInfo{}
	}

	readSetting := func(schema, key string) string {
		out, err := exec.CommandContext(ctx, "gsettings", "get", schema, key).Output()
		if err != nil {
			return ""
		}
		return strings.Trim(strings.TrimSpace(string(out)), "'\"")
	}

	info := model.ProxyInfo{Source: "linux-gsettings"}
	if h, p := readSetting("org.gnome.system.proxy.http", "host"), readSetting("org.gnome.system.proxy.http", "port"); h != "" && p != "" && p != "0" {
		info.HTTPURL = "http://" + h + ":" + p
	}
	if h, p := readSetting("org.gnome.system.proxy.https", "host"), readSetting("org.gnome.system.proxy.https", "port"); h != "" && p != "" && p != "0" {
		info.HTTPSURL = "http://" + h + ":" + p
	}
	if h, p := readSetting("org.gnome.system.proxy.socks", "host"), readSetting("org.gnome.system.proxy.socks", "port"); h != "" && p != "" && p != "0" {
		info.SOCKSURL = "socks5://" + h + ":" + p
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
