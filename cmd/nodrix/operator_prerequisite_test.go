package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOperatorControllerTrustGuide(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		root := t.TempDir()
		p := trustFixturePlan(filepath.Join(root, "trust"))
		prefix := strings.Join([]string{p.Directory, "localhost 127.0.0.1", p.AuthorityNotAfter, p.ServingNotAfter}, "\n") + "\n"
		var out bytes.Buffer
		c := operatorConsole{ctx: context.Background(), lang: lang, in: bufio.NewReader(strings.NewReader(prefix + "no\n")), out: &out}
		if e := c.controllerTrust(); !errors.Is(e, errConsoleBack) {
			t.Fatal("cancel trust", e)
		}
		if _, e := os.Lstat(p.Directory); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("canceled trust created")
		}
		out.Reset()
		c.in = bufio.NewReader(strings.NewReader(prefix + "yes\n"))
		if e := c.controllerTrust(); e != nil || !strings.Contains(out.String(), "trust_prepared") || strings.Contains(out.String(), "PRIVATE KEY") {
			t.Fatal("guided trust", e)
		}
	}
}
func TestOperatorNativePackageGuidePreviewCancel(t *testing.T) {
	f := newNativePackageFixture(t)
	var out bytes.Buffer
	input := strings.Join([]string{"agent", f.plan.Config, "wrong", "path_iperf3", "fixture-native", "", "", "", "no"}, "\n") + "\n"
	c := operatorConsole{ctx: context.Background(), lang: "fa", in: bufio.NewReader(strings.NewReader(input)), out: &out}
	if e := c.nativePackages(); !errors.Is(e, errConsoleBack) {
		t.Fatal("cancel package plan", e)
	}
	if !strings.Contains(out.String(), "native_effects_previewed") || !strings.Contains(out.String(), "fixture-native=1.0-1") {
		t.Fatal("missing exact native preview")
	}
	f.f.absent(f.log, f.executable)
}
