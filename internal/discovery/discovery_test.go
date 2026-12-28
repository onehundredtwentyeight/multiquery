package discovery

import (
	"reflect"
	"testing"
)

func TestParseScutilDNS(t *testing.T) {
	sample := `DNS configuration

resolver #1
  nameserver[0] : 127.0.0.53
  nameserver[1] : 8.8.8.8
  flags    : Request A records
  reach    : 0x00030002

resolver #2
  domain   : placeholder-27921.hostname.internal
  nameserver[0] : 127.0.0.1
  port     : 1
  flags    : Supplemental, Request A records

resolver #3
  domain   : local
  options  : mdns
  nameserver[0] : 224.0.0.251

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.0.1
`
	got := parseScutilDNS(sample)
	want := []string{"127.0.0.53", "8.8.8.8"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseScutilDNS() = %v, want %v", got, want)
	}
}

func TestParseIPConfigGetPacket(t *testing.T) {
	sample := `
op = BOOTREPLY
server_identifier (ip): 192.168.0.1
domain_name_server (ip_mult): {192.168.0.1, 0.0.0.0, 192.168.0.1}
`
	got := parseIPConfigGetPacket(sample)
	want := []string{"192.168.0.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseIPConfigGetPacket() = %v, want %v", got, want)
	}
}

func TestParseScutilProxy(t *testing.T) {
	sample := `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  HTTPEnable : 1
  HTTPPort : 2080
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 2080
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 2080
  SOCKSProxy : 127.0.0.1
}`
	got := parseScutilProxy(sample)
	if !got.Active {
		t.Fatalf("expected active proxy")
	}
	if got.HTTPURL != "http://127.0.0.1:2080" || got.HTTPSURL != "http://127.0.0.1:2080" || got.SOCKSURL != "socks5://127.0.0.1:2080" {
		t.Fatalf("unexpected proxy URLs: %+v", got)
	}
	if len(got.Exceptions) != 2 {
		t.Fatalf("expected 2 exceptions, got %v", got.Exceptions)
	}
}

func TestParseLinuxParsers(t *testing.T) {
	resolv := "# comment\nnameserver 1.1.1.1\nnameserver 0.0.0.0\nnameserver 2606:4700:4700::1111\n"
	if got, want := parseResolvConf(resolv), []string{"1.1.1.1", "2606:4700:4700::1111"}; !reflect.DeepEqual(got, want) {
		t.Errorf("parseResolvConf = %v, want %v", got, want)
	}

	dhc := `lease {
  option domain-name-servers 192.168.1.1, 8.8.4.4;
}
lease {
  option domain-name-servers 10.0.0.1;
}`
	if got, want := parseDHClientLeases(dhc), []string{"10.0.0.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("parseDHClientLeases = %v, want %v", got, want)
	}

	nm := "IP4.DNS[1]:192.168.10.1\nIP6.DNS[1]:2001\\:4860\\:4860\\:\\:8888\n"
	if got, want := parseNMCLIDNS(nm), []string{"192.168.10.1", "2001:4860:4860::8888"}; !reflect.DeepEqual(got, want) {
		t.Errorf("parseNMCLIDNS = %v, want %v", got, want)
	}

	resolved := "Global:\nLink 2 (eth0): 192.168.1.1 1.1.1.1#cloudflare-dns.com\n"
	if got, want := parseResolvectlDNS(resolved), []string{"192.168.1.1", "1.1.1.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("parseResolvectlDNS = %v, want %v", got, want)
	}
}
