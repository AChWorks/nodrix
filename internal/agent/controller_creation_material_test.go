package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Actual protected source publication and production PostgreSQL/mTLS/SQLite
// dispatch; only native service activation/inspection is simulated here.
type creationMaterialFixture struct {
	routeFixtureEngine
	dir         string
	provisioner engine.NativeMaterialProvisioner
}

func (a *creationMaterialFixture) Claims(v protocol.Resource) []string { return nil }
func (a *creationMaterialFixture) ProvisionCreationMaterial(c protocol.Command, b protocol.MaterialBundle) error {
	return a.provisioner.ProvisionCreationMaterial(c, b)
}
func (a *creationMaterialFixture) Ensure(ctx context.Context, v protocol.Resource) error {
	ref := ""
	if v.Backhaul != nil {
		ref = v.Backhaul.Credential
	} else if v.FRP != nil {
		ref = v.FRP.Credential
	}
	data, e := os.ReadFile(filepath.Join(a.dir, ref))
	if e != nil || len(data) == 0 {
		return errors.New("selected source missing")
	}
	return a.routeFixtureEngine.Ensure(ctx, v)
}

func testCreationMaterialMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	owner := "material-fixture-owner"
	for _, n := range []*fixtureNode{a, b} {
		bhDir, frpDir := t.TempDir(), t.TempDir()
		n.registry["backhaul"] = &creationMaterialFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}, dir: bhDir, provisioner: engine.Backhaul{Credentials: bhDir}}
		n.registry["frp"] = &creationMaterialFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}, dir: frpDir, provisioner: engine.FRP{Server: &engine.FRPRoleRuntime{Credentials: frpDir}, Client: &engine.FRPRoleRuntime{Credentials: frpDir}}}
		n.reopen(t, ctx)
	}
	driverCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.RunCreationPlans(driverCtx, nil, owner, 2*time.Second) }()
	defer func() { cancel(); <-done }()
	pair := controller.CreationPair{NodeA: a.id, NodeB: b.id}
	var prior []byte
	for _, d := range []controller.PairCreationDraft{
		{WorkflowID: "material-backhaul", Pair: pair, Transfer: []controller.PairEndpoint{
			{Node: a.id, Resource: protocol.Resource{Engine: "backhaul", Instance: "material", Backhaul: &protocol.Backhaul{Role: "server", Transport: "wss", Tunnel: "192.0.2.201:19100", Native: &protocol.BackhaulNativeConfig{}}}},
			{Node: b.id, Resource: protocol.Resource{Engine: "backhaul", Instance: "material", Backhaul: &protocol.Backhaul{Role: "client", Transport: "wss", Tunnel: "192.0.2.201:19100"}}},
		}},
		{WorkflowID: "material-frp", Pair: pair, Transfer: []controller.PairEndpoint{
			{Node: a.id, Resource: protocol.Resource{Engine: "frp", Instance: "material", FRP: &protocol.FRP{Server: &protocol.FRPServer{Control: "192.0.2.201:17100", Registration: &protocol.FRPRegistrationConfig{Bind: "127.0.0.1:17101"}}}}},
			{Node: b.id, Resource: protocol.Resource{Engine: "frp", Instance: "material", FRP: &protocol.FRP{Client: &protocol.FRPClient{Server: "192.0.2.201:17100", Proxies: []protocol.FRPProxy{}}}}},
		}},
	} {
		review, err := s.PreviewPanelCreationPair(ctx, d, owner)
		if err != nil {
			t.Fatal(d.WorkflowID, err)
		}
		plan, err := s.ConfirmPanelCreation(ctx, review, owner)
		if err != nil {
			t.Fatal(d.WorkflowID, err)
		}
		again, err := s.ConfirmPanelCreation(ctx, review, owner)
		if err != nil || again.Revision != plan.Revision {
			t.Fatal("confirmation replay", err)
		}
		// Earlier peers neither execute nor receive the selected new material.
		old, err := s.Poll(ctx, a.id, protocol.PollRequest{Version: protocol.Version, Node: a.id, Epoch: a.j.epoch, ConfiguredAdapters: []string{"backhaul", "frp"}})
		if err != nil || len(old.Commands) != 0 || len(old.CreationMaterials) != 0 {
			t.Fatal("incompatible material dispatch", err)
		}
		deadline := time.Now().Add(15 * time.Second)
		for {
			for _, n := range []*fixtureNode{a, b} {
				if err = n.sync.cycle(ctx); err != nil {
					t.Fatal(err)
				}
			}
			status, e := s.ReadCreationPlan(ctx, d.WorkflowID)
			if e != nil {
				t.Fatal(e)
			}
			if status.Progress.State == "complete" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("workflow did not finish: %s", status.Progress.State)
			}
			time.Sleep(100 * time.Millisecond)
		}
		var shared []byte
		for _, stage := range plan.Stages {
			for _, c := range stage.Commands {
				n := a
				if c.Node == b.id {
					n = b
				}
				dir := n.registry[c.Resource.Engine].(*creationMaterialFixture).dir
				ref := c.CreationMaterial.Reference(c.Resource, c.Node, "token")
				raw, e := os.ReadFile(filepath.Join(dir, ref))
				if e != nil || len(raw) != 64 {
					t.Fatal("missing generated token", e)
				}
				if shared == nil {
					shared = raw
				} else if !bytes.Equal(shared, raw) {
					t.Fatal("pair received different generated tokens")
				}
				if c.CreationMaterial.CertificateName != "" {
					cert, err := os.ReadFile(filepath.Join(dir, c.CreationMaterial.Reference(c.Resource, c.Node, "certificate")))
					if err != nil {
						t.Fatal("missing certificate", err)
					}
					key, err := os.ReadFile(filepath.Join(dir, c.CreationMaterial.Reference(c.Resource, c.Node, "key")))
					if err != nil {
						t.Fatal("missing key", err)
					}
					pair, err := tls.X509KeyPair(cert, key)
					if err != nil {
						t.Fatal("invalid generated TLS pair", err)
					}
					leaf, err := x509.ParseCertificate(pair.Certificate[0])
					if err != nil || leaf.VerifyHostname("192.0.2.201") != nil {
						t.Fatal("invalid selected TLS identity", err)
					}
				}
				if c.CreationMaterial.Registration {
					v, e := os.ReadFile(filepath.Join(dir, c.CreationMaterial.Reference(c.Resource, c.Node, "registration")))
					if e != nil || !json.Valid(v) {
						t.Fatal("missing registration credential", e)
					}
				}
				j, e := s.Job(ctx, c.ID)
				if e != nil || j.State != "verified" {
					t.Fatal("ordinary job receipt missing", e)
				}
				pub, e := json.Marshal(j)
				if e != nil || bytes.Contains(pub, raw) {
					t.Fatal("credential leaked in public job")
				}
				n.reopen(t, ctx)
			}
		}
		if bytes.Equal(prior, shared) {
			t.Fatal("independent workflows reused token")
		}
		prior = shared
	}
	t.Log("CREATION_MATERIAL_MTLS_PASS generated pair tokens, selected WSS TLS pair, split-stage FRP registration, private publication, receipt, exact confirmation retry, old-peer deferral and journal reopen; native service effects synthetic")
}
