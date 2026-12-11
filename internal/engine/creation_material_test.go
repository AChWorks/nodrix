package engine

import (
	"bytes"
	"github.com/AChWorks/nodrix/internal/protocol"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeCreationMaterialPublication(t *testing.T) {
	dir := t.TempDir()
	m := &protocol.CreationMaterial{WorkflowID: "workflow", Token: true}
	c := protocol.Command{ID: "create", Node: "node", Action: "ensure", CreationMaterial: m, Resource: protocol.Resource{Engine: "backhaul", Instance: "native", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19000"}}}
	ref := m.Reference(c.Resource, c.Node, "token")
	c.Resource.Backhaul.Credential = ref
	a := Backhaul{Credentials: dir}
	bundle := protocol.MaterialBundle{ref: []byte("synthetic-fixture-token")}
	if err := a.ProvisionCreationMaterial(c, bundle); err != nil {
		t.Fatal(err)
	}
	if err := a.ProvisionCreationMaterial(c, bundle); err != nil {
		t.Fatal("exact retry", err)
	}
	raw, err := regularOwnedBy(filepath.Join(dir, ref), true, uint32(os.Geteuid()))
	if err != nil || !bytes.Equal(raw, bundle[ref]) {
		t.Fatal("local source not retained", err)
	}
	if err = a.ProvisionCreationMaterial(c, protocol.MaterialBundle{ref: []byte("different-fixture")}); err == nil {
		t.Fatal("replaced existing shared source")
	}
	if err = a.ProvisionCreationMaterial(c, protocol.MaterialBundle{ref: bundle[ref], "unselected": []byte("fixture")}); err == nil {
		t.Fatal("unexpected material accepted")
	}
	raw, err = regularOwnedBy(filepath.Join(dir, ref), true, uint32(os.Geteuid()))
	if err != nil || !bytes.Equal(raw, bundle[ref]) {
		t.Fatal("original source changed", err)
	}
	// FRP uses the selected role directory rather than the other role.
	serverDir, clientDir := t.TempDir(), t.TempDir()
	c.Resource = protocol.Resource{Engine: "frp", Instance: "native", FRP: &protocol.FRP{Client: &protocol.FRPClient{Server: "127.0.0.1:17000", Proxies: []protocol.FRPProxy{}}}}
	ref = m.Reference(c.Resource, c.Node, "token")
	c.Resource.FRP.Credential = ref
	f := FRP{Server: &FRPRoleRuntime{Credentials: serverDir}, Client: &FRPRoleRuntime{Credentials: clientDir}}
	if err = f.ProvisionCreationMaterial(c, protocol.MaterialBundle{ref: []byte("synthetic-frp")}); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(clientDir, ref)); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(serverDir, ref)); !os.IsNotExist(err) {
		t.Fatal("wrong role directory touched")
	}
}
