package engine

import (
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSelectedNativeTemplateInstance(t *testing.T) {
	v := protocol.Resource{Engine: "backhaul", Instance: "selected"}
	digest := protocol.Digest([]byte(v.Key()))
	for _, tc := range []struct{ template, want string }{
		{"/etc/systemd/system/nodrix-backhaul@.service", "nodrix-backhaul@" + digest + ".service"},
		{"/etc/systemd/system/independent-backhaul@.service", "independent-backhaul@" + digest + ".service"},
		{"", "nodrix-backhaul@" + digest + ".service"},
	} {
		b := Backhaul{Root: "/selected/root", Template: tc.template}
		dir, name := b.instance(v)
		if name != tc.want || dir != filepath.Join(b.Root, digest) {
			t.Fatal(tc, dir, name)
		}
	}
	if got := templateInstance("/etc/systemd/system/selected-frpc@.service", "nodrix-frp-client", "exact"); got != "selected-frpc@exact.service" {
		t.Fatal(got)
	}
}

func TestNativeOwnershipBindsNoncanonicalUnit(t *testing.T) {
	v := protocol.Resource{Engine: "backhaul", Instance: "selected"}
	b := Backhaul{Root: "/selected/root", Digest: protocol.Digest([]byte("binary")), Template: "/etc/systemd/system/nodrix-backhaul@.service"}
	canonical := b.identity(v)
	if canonical.Unit != "" {
		t.Fatal("canonical legacy ownership changed")
	}
	old := canonical.marker([]byte("config"), nil)
	b.Template = "/etc/systemd/system/independent@.service"
	selected := b.identity(v)
	if selected.Unit == "" || selected.matches(old) {
		t.Fatal("legacy ownership rebound to independent unit")
	}
	marker := selected.marker([]byte("config"), nil)
	if canonical.matches(marker) || !selected.matches(marker) {
		t.Fatal("incorrect selected ownership")
	}
	b.Template = "/etc/systemd/system/other@.service"
	if b.identity(v).matches(marker) {
		t.Fatal("independent instance silently rebound")
	}
}
