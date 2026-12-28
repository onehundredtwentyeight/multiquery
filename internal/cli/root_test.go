package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestRootCmd_NoArgsShowsQuickStart(t *testing.T) {
	exitCode := -1
	cmd := newRootCmd(&exitCode)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error on 0 args: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	got := out.String()
	for _, want := range []string{
		"Usage:",
		"Quick Start:",
		"multiquery example.com/linkfile",
		"Run 'multiquery --help' for the full list of commands and flags.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no-args output missing %q\nfull output:\n%s", want, got)
		}
	}
}

func TestRootCmd_TooManyArgsErrors(t *testing.T) {
	exitCode := 0
	cmd := newRootCmd(&exitCode)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"a.com", "b.com"})

	if err := cmd.Execute(); err == nil {
		t.Fatalf("expected error when >1 args are passed")
	}
}
