package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The native lifecycle transaction is exercised with exact files and a
// controllable service boundary. Installed process qualification is separate.
func TestNativeCertificateApplicationActivationAndRecovery(t *testing.T) {
	for _, initial := range []string{protocol.InstanceActive, protocol.InstanceStopped} {
		for _, scenario := range []string{"apply", "start-interrupted", "stop-interrupted", "missing-generation", "stale-selection"} {
			if initial == protocol.InstanceStopped && (scenario == "start-interrupted" || scenario == "stop-interrupted") {
				continue
			}
			t.Run(initial+"/"+scenario, func(t *testing.T) {
				f := makeReplacementFixture(t, "backhaul")
				ctx := context.Background()
				running := initial == protocol.InstanceActive
				stops, starts, incarnation := 0, 0, 1
				stopFault, startFault := scenario == "stop-interrupted", scenario == "start-interrupted"
				manager := migrationProcessManager{
					read: func() (map[string]string, error) {
						if running {
							return map[string]string{"MainPID": "123", "ActiveState": "active", "UnitFileState": "enabled"}, nil
						}
						return map[string]string{"MainPID": "0", "ActiveState": "inactive", "UnitFileState": "disabled"}, nil
					},
					stopProcess: func() error {
						stops++
						running = false
						incarnation++
						if stopFault {
							stopFault = false
							return errors.New("stop response interrupted")
						}
						return nil
					},
				}
				observe := func(id nativeInstanceIdentity) func(context.Context) (InstanceObservation, error) {
					return func(context.Context) (InstanceObservation, error) {
						m, err := readNativeInstance(id, f.dir, uint32(f.uid), f.layout)
						if err != nil || m == nil {
							return InstanceObservation{}, errors.Join(ErrForeign, err)
						}
						state := protocol.InstanceStopped
						if running {
							state = protocol.InstanceActive
						}
						return InstanceObservation{State: state, Owned: true, Identity: id.Spec, Revision: protocol.Digest([]byte(id.Spec + state + strconv.Itoa(incarnation)))}, nil
					}
				}
				start := func(id nativeInstanceIdentity) func(context.Context) error {
					return func(context.Context) error {
						if running {
							return errors.New("already running")
						}
						if _, err := observe(id)(ctx); err != nil {
							return err
						}
						starts++
						if startFault {
							startFault = false
							return errors.New("start interrupted")
						}
						incarnation++
						running = true
						return nil
					}
				}
				selected, err := observe(f.before)(ctx)
				if err != nil {
					t.Fatal(err)
				}
				source := nativeVersionEndpoint{identity: f.before, dir: f.dir, unit: "fixture.service", layout: f.layout, service: nativeUnit{EngineGID: f.gid}, manager: manager}
				target := source
				target.identity = f.after
				loads := 0
				app := nativeCertificateApplication{
					source: source, target: target, ownerUID: f.uid, ownerGID: f.gid,
					plan:          NativeCertificatePlan{Snapshot: f.plan, Selected: selected, Activation: initial},
					observeSource: observe(f.before), observeTarget: observe(f.after),
					startSource: start(f.before), startTarget: start(f.after),
					loadTarget: func() (map[string][]byte, error) {
						loads++
						if scenario == "missing-generation" || loads > 1 {
							return nil, errors.New("generation unavailable")
						}
						m := map[string][]byte{}
						for name, raw := range f.next {
							m[name] = append([]byte(nil), raw...)
						}
						return m, nil
					},
				}
				if scenario == "stale-selection" {
					incarnation++
				}
				err = app.apply(ctx, true, false)
				switch scenario {
				case "missing-generation", "stale-selection":
					if err == nil || !IsNoEffect(err) || stops != 0 || starts != 0 {
						t.Fatal("unavailable or stale input had effects", err, stops, starts)
					}
					f.assertMaterial(t, false)
					return
				case "start-interrupted", "stop-interrupted":
					if err == nil || IsNoEffect(err) || running {
						t.Fatal("interruption incorrectly treated as success or no-effect", err)
					}
					if err = app.apply(ctx, true, true); err != nil {
						t.Fatal("resume durable stage without source material", err)
					}
				default:
					if err != nil {
						t.Fatal(err)
					}
				}
				f.assertMaterial(t, true)
				if running != (initial == protocol.InstanceActive) || loads != 1 {
					t.Fatal("activation or staged material changed", running, loads)
				}
				if initial == protocol.InstanceStopped && (starts != 0 || stops != 0) {
					t.Fatal("intentional pause caused an activation effect")
				}
				if err = os.WriteFile(filepath.Join(f.dir, backhaulUsageName), []byte("[{\"traffic\":999}]"), 0660); err != nil {
					t.Fatal(err)
				}
				if err = app.apply(ctx, false, true); err != nil {
					t.Fatal("explicit rollback", err)
				}
				f.assertMaterial(t, false)
				raw, err := os.ReadFile(filepath.Join(f.dir, backhaulUsageName))
				if err != nil || string(raw) != "[{\"traffic\":999}]" || running != (initial == protocol.InstanceActive) {
					t.Fatal("rollback lost latest usage or activation", err, running)
				}
				oldStarts, oldStops := starts, stops
				if err = app.apply(ctx, false, true); err != nil || starts != oldStarts || stops != oldStops {
					t.Fatal("rollback replay had extra effect", err)
				}
			})
		}
	}
}

func TestNativeCertificatePlanExactIntent(t *testing.T) {
	for _, role := range []string{"backhaul", "frps", "frpc"} {
		t.Run(role, func(t *testing.T) {
			name := "frp"
			if role == "backhaul" {
				name = role
			}
			f := makeReplacementFixture(t, name)
			from := protocol.Resource{Engine: name, Instance: "fixture"}
			switch role {
			case "backhaul":
				from.Backhaul = &protocol.Backhaul{Role: "server", Transport: "wss", Tunnel: "127.0.0.1:7000", Entry: "127.0.0.1:7001", Backend: "localhost:7002", Credential: "token", TLS: &protocol.BackhaulTLS{Certificate: "old-cert", Key: "old-key"}}
			case "frps":
				from.FRP = &protocol.FRP{Credential: "token", Server: &protocol.FRPServer{Control: "127.0.0.1:7000", ForceTLS: true, TLS: protocol.FRPMaterial{Certificate: "old-cert", Key: "old-key", TrustedCA: "ca"}}}
			case "frpc":
				from.FRP = &protocol.FRP{Credential: "token", Client: &protocol.FRPClient{Server: "localhost:7000", EnableTLS: true, ServerName: "fixture.invalid", TLS: protocol.FRPMaterial{Certificate: "old-cert", Key: "old-key", TrustedCA: "ca"}, Proxies: []protocol.FRPProxy{{Name: "fixture", Protocol: "tcp", Backend: "127.0.0.1:7001", RemotePort: 7002}}}}
			}
			original, err := json.Marshal(from)
			if err != nil || from.Validate() != nil {
				t.Fatal("invalid fixture", err, from.Validate())
			}
			generation := "cert-" + protocol.Digest(f.next["tls.crt"])
			to, err := protocol.CertificateGenerationResource(from, generation)
			if err != nil || !exactCertificateIntent(from, to) {
				t.Fatal("exact certificate projection failed", err)
			}
			if raw, _ := json.Marshal(from); !bytes.Equal(raw, original) {
				t.Fatal("projection mutated the existing resource")
			}
			var adapter Adapter = FRP{}
			if role == "backhaul" {
				adapter = Backhaul{}
			}
			if !reflect.DeepEqual(adapter.Claims(from), adapter.Claims(to)) {
				t.Fatal("certificate projection altered resource claims")
			}
			before := f.plan.Before.Marker
			after := f.plan.After
			updated, _ := json.Marshal(to)
			before.Spec, after.Spec = protocol.Digest(original), protocol.Digest(updated)
			binding := NativeVersionBinding{
				Selection: NativeArtifactSelection{Binary: "/fixture/native", Digest: before.Binary, Template: "/fixture/unit", TemplateDigest: protocol.Digest([]byte("template"))},
				Resource:  from.Key(), Spec: before.Spec, Directory: f.dir, Unit: "fixture.service", UID: 123, GID: 123,
			}
			nextBinding := binding
			nextBinding.Spec = after.Spec
			p := NativeCertificatePlan{
				Source: binding, Target: nextBinding,
				Snapshot:   nativeSnapshotReplacement{Before: f.plan.Before, After: after, Operation: f.plan.Operation},
				Selected:   InstanceObservation{State: protocol.InstanceActive, Owned: true, Identity: protocol.Digest([]byte("identity")), Revision: protocol.Digest([]byte("revision"))},
				Activation: protocol.InstanceActive, PreviousGeneration: "cert-" + protocol.Digest(f.old["tls.crt"]),
			}
			p.Snapshot.Before.Marker = before
			if err := p.ValidateFor(from, to, p.Snapshot.Operation); err != nil {
				t.Fatal("valid prepared intent", err)
			}
			for _, mutate := range []func(*NativeCertificatePlan){
				func(p *NativeCertificatePlan) { p.Target.UID++ },
				func(p *NativeCertificatePlan) { p.Target.Directory += "-different" },
				func(p *NativeCertificatePlan) { p.Snapshot.After.Config = protocol.Digest([]byte("different")) },
				func(p *NativeCertificatePlan) {
					p.Snapshot.After.Materials["tls.crt"] = protocol.Digest([]byte("different"))
				},
				func(p *NativeCertificatePlan) { p.Selected.Owned = false },
			} {
				raw, _ := json.Marshal(p)
				var changed NativeCertificatePlan
				if err = json.Unmarshal(raw, &changed); err != nil {
					t.Fatal(err)
				}
				mutate(&changed)
				if changed.ValidateFor(from, to, p.Snapshot.Operation) == nil {
					t.Fatal("changed preparation accepted")
				}
			}
			other, err := protocol.CertificateGenerationResource(from, generation)
			if err != nil {
				t.Fatal(err)
			}
			if role == "backhaul" {
				other.Backhaul.Tunnel = "127.0.0.1:8000"
			} else {
				other.FRP.Credential = "different"
			}
			if exactCertificateIntent(from, other) || p.ValidateFor(from, other, p.Snapshot.Operation) == nil || exactCertificateIntent(to, to) {
				t.Fatal("non-certificate or no-op intent admitted")
			}
		})
	}
}
