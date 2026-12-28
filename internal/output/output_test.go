package output

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

func TestRenderHeader_WithAndWithoutElapsed(t *testing.T) {
	tgt := model.Target{Host: "google.com", URL: "https://google.com/"}
	env := model.DiscoveredEnv{
		OS:        "darwin",
		Arch:      "arm64",
		Interface: "en0",
		SystemDNS: []string{"1.1.1.1"},
		DHCPDNS:   []string{"192.168.0.1"},
		DHCPNote:  "ipconfig getpacket en0",
		Proxy: model.ProxyInfo{
			Active:    true,
			Source:    "macos-scutil",
			Effective: "http://127.0.0.1:2080",
		},
	}

	var pre bytes.Buffer
	RenderHeader(&pre, tgt, env, -1, true)
	if strings.Contains(pre.String(), "Elapsed:") {
		t.Errorf("expected no Elapsed when durationMs < 0, got:\n%s", pre.String())
	}
	if !strings.Contains(pre.String(), "System DNS: 1.1.1.1") || !strings.Contains(pre.String(), "Proxy:      http://127.0.0.1:2080") {
		t.Errorf("header missing expected fields:\n%s", pre.String())
	}

	var post bytes.Buffer
	UpdateHeaderElapsed(&post, env, 6629, true)
	if !strings.Contains(post.String(), "Elapsed: 6629ms") {
		t.Errorf("UpdateHeaderElapsed missing Elapsed: 6629ms, got %q", post.String())
	}
	if !strings.HasPrefix(post.String(), "\033[5A\r\033[2K") || !strings.HasSuffix(post.String(), "\033[5B\r") {
		t.Errorf("unexpected cursor sequence: %q", post.String())
	}
}

func TestSpinner_LifecycleRaceFree(t *testing.T) {
	var buf bytes.Buffer
	sp := NewSpinner(&buf, true)
	sp.Start("Checking DNS health...")
	time.Sleep(150 * time.Millisecond)
	sp.SetStage("Probing IPs...")
	time.Sleep(120 * time.Millisecond)
	sp.Stop()
	// Calling Stop twice must be safe (idempotent).
	sp.Stop()

	out := buf.String()
	if !strings.Contains(out, "Checking DNS health...") {
		t.Errorf("expected initial stage in spinner output, got %q", out)
	}
	if !strings.HasSuffix(out, "\r\033[2K") {
		t.Errorf("expected cleared line on Stop, got %q", out)
	}
}
