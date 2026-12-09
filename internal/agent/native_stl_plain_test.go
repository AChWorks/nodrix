package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Actual published STL in a dedicated guest, with a private network and
// mount namespace per endpoint. The installed state and units are untouched.
func TestNativeSTLPlainLab(t *testing.T) {
	phase := os.Getenv("NODRIX_TEST_STL_PLAIN_PHASE")
	if phase == "" {
		t.Skip("select isolated dedicated guest fixture")
	}
	scope, err := os.ReadFile("/root/nodrix-lab/SCOPE")
	if os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(scope)) != "AChWorks/nodrix#1 dedicated lab" {
		t.Fatal("dedicated guest required")
	}
	n, e := os.Readlink("/proc/self/ns/net")
	host, he := os.Readlink("/proc/1/ns/net")
	if e != nil || he != nil || n == host {
		t.Fatal("private network namespace required")
	}
	dir := os.Getenv("NODRIX_TEST_STL_PLAIN_STATE")
	if !strings.HasPrefix(dir, "/root/nodrix-lab/r1-plain-") || filepath.Base(dir) != "a" && filepath.Base(dir) != "b" {
		t.Fatal("selected fixture state required")
	}
	a, e := os.Stat(filepath.Join(dir, "stl-state"))
	b, be := os.Stat("/var/lib/simple-tun-link")
	if e != nil || be != nil || !os.SameFile(a, b) {
		t.Fatal("private provider state mount required", e, be)
	}
	if _, e = os.Stat("/run/systemd/system"); !os.IsNotExist(e) {
		t.Fatal("isolated systemd runtime required")
	}
	var cfg struct {
		Link           protocol.Resource
		Binary, Digest string
		WGCreate       *engine.WireGuardCreate `json:",omitempty"`
	}
	raw, e := os.ReadFile(filepath.Join(dir, "fixture.json"))
	if e != nil || json.Unmarshal(raw, &cfg) != nil || !protocol.ValidDigest(cfg.Digest) || (phase != "wg-create" && phase != "wg-import" && phase != "wg-handoff-key" && phase != "wg-handoff-import" && (cfg.Link.Validate() != nil || cfg.Link.Link == nil)) {
		t.Fatal("invalid fixture", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	stl := engine.STL{Binary: cfg.Binary, IP: "/usr/sbin/ip", Digest: cfg.Digest}
	save := func() {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "fixture.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	node := "plain-fixture"
	protected := os.Getenv("NODRIX_TEST_STL_PROTECTED_DELIVERY") == "1"
	if protected {
		node += "-" + filepath.Base(dir)
	}
	if strings.HasPrefix(phase, "wg-handoff-") {
		if !protected {
			t.Fatal("select the isolated protected delivery fixture")
		}
		j, err := Open(ctx, filepath.Join(dir, "journal.db"), node, "r1", engine.Registry{"stl": stl})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if j != nil {
				j.Close()
			}
		}()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		keyFile := filepath.Join(dir, "recipient.pub")
		envelopeFile := filepath.Join(dir, "handoff.envelope")
		switch phase {
		case "wg-handoff-key":
			key, err := j.handoffKey(ctx)
			must(err)
			must(os.WriteFile(keyFile, key.PublicKey().Bytes(), 0600))
		case "wg-handoff-seal":
			selection := protocol.HandoffSelection{ID: "native-fixture-transfer", Sender: "plain-fixture-a", Recipient: "plain-fixture-b", Mode: "wireguard", LinkID: cfg.Link.Instance}
			_, err := j.StageHandoffSource(ctx, HandoffSourceSelection{selection, filepath.Join(dir, "private.handoff")})
			must(err)
			pub, err := os.ReadFile(keyFile)
			must(err)
			task := protocol.HandoffTask{Intent: protocol.HandoffIntent{HandoffSelection: selection, Epoch: "r1", Actor: "fixture"}, RecipientKey: pub}
			envelope, err := j.sealHandoff(ctx, task)
			must(err)
			encoded, err := json.Marshal(envelope)
			must(err)
			must(os.WriteFile(envelopeFile, encoded, 0600))
		case "wg-handoff-import":
			if cfg.WGCreate == nil {
				t.Fatal("missing independently selected recipient inputs")
			}
			key, err := j.handoffKey(ctx)
			must(err)
			encoded, err := os.ReadFile(envelopeFile)
			must(err)
			var envelope protocol.HandoffEnvelope
			must(json.Unmarshal(encoded, &envelope))
			intent := envelope.Binding.Intent
			if intent.HandoffSelection != (protocol.HandoffSelection{ID: "native-fixture-transfer", Sender: "plain-fixture-a", Recipient: node, Mode: "wireguard", LinkID: cfg.WGCreate.LinkID}) {
				t.Fatal("wrong fixture selection")
			}
			task := protocol.HandoffTask{Intent: intent, RecipientKey: key.PublicKey().Bytes(), Envelope: &envelope}
			receipt, err := j.openHandoff(ctx, task, key)
			must(err)
			// Simulate a lost receive ACK and process restart. Reopen the
			// original Journal and key; deliver the same sealed envelope.
			j.Close()
			j, err = Open(ctx, filepath.Join(dir, "journal.db"), node, "r1", engine.Registry{"stl": stl})
			must(err)
			key, err = j.handoffKey(ctx)
			must(err)
			again, err := j.openHandoff(ctx, task, key)
			must(err)
			if receipt != again {
				t.Fatal("received receipt changed on restart")
			}
			original, err := j.receivedHandoffOriginal(ctx, receipt)
			must(err)
			defer clear(original)
			review, err := stl.PreviewProtectedHandoff(ctx, intent.Mode, intent.LinkID, original)
			must(err)
			if !review.MatchesWireGuardRecipient(*cfg.WGCreate) {
				t.Fatal("received native preview differs from independently reviewed endpoint")
			}
			wrong := bytes.Clone(original)
			wrong[len(wrong)-1] ^= 1
			if _, err := stl.ImportProtectedHandoff(ctx, review, wrong, engine.STLCarrierLocalOptions{}); err == nil {
				t.Fatal("changed bytes reached native import")
			}
			clear(wrong)
			result, err := stl.ImportProtectedHandoff(ctx, review, original, engine.STLCarrierLocalOptions{})
			must(err)
			if result.Resource == nil || result.Carrier != nil || result.Resource.Validate() != nil {
				t.Fatal("missing exact native recipient resource")
			}
			// Native effect response loss is not new creation. Replay the
			// original import and require the same provider incarnation.
			replay, err := stl.ImportProtectedHandoff(ctx, review, original, engine.STLCarrierLocalOptions{})
			must(err)
			if !reflect.DeepEqual(result, replay) {
				t.Fatal("original import replay changed resource identity")
			}
			cfg.Link = *result.Resource
			cfg.WGCreate = nil
			save()
			t.Log("NATIVE_PROTECTED_RECEIVE_IMPORT_REPLAY_PASS")
		default:
			t.Fatal("unknown protected delivery fixture phase")
		}
		t.Log("NATIVE_PROTECTED_DELIVERY_PASS", phase)
		return
	}
	if phase == "wg-create" || phase == "wg-import" {
		if cfg.WGCreate == nil {
			t.Fatal("missing selected public WG request")
		}
		path := filepath.Join(dir, "private.handoff")
		var v protocol.Resource
		var err error
		if phase == "wg-create" {
			v, err = stl.CreateWireGuard(ctx, *cfg.WGCreate, path)
		} else {
			preview, pe := stl.PreviewWireGuard(ctx, path)
			if pe != nil {
				t.Fatal(pe)
			}
			req := cfg.WGCreate
			if preview.Resource.Instance != req.LinkID || preview.Resource.Link.Local != req.Local || preview.Resource.Link.Peer != req.Peer ||
				preview.Resource.Link.UnderlayLocal != req.UnderlayLocal || preview.Resource.Link.UnderlayPeer != req.UnderlayPeer ||
				preview.Resource.Link.WireGuard.ListenPort != req.ListenPort || preview.Resource.Link.WireGuard.PeerPort != req.PeerPort {
				t.Fatal("protected preview public identity differs")
			}
			v, err = stl.ImportWireGuard(ctx, path, preview)
		}
		if err != nil || v.Validate() != nil {
			t.Fatal("native protected pairing failed", err)
		}
		cfg.Link = v
		cfg.WGCreate = nil
		save()
		t.Log("STL_TUNING_WG_PROTECTED_PAIR_PASS", phase)
		return
	}
	j, e := Open(ctx, filepath.Join(dir, "journal.db"), node, "r1", engine.Registry{"stl": stl})
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	c := func(id, action string) protocol.Command {
		x := protocol.Command{ID: id, Node: node, Epoch: "r1", Actor: "fixture", Action: action, Resource: cfg.Link}
		x.Version = x.WireVersion()
		return x
	}
	run := func(x protocol.Command) protocol.Receipt {
		t.Helper()
		r, e := j.Execute(ctx, x, "remote", nil)
		if e != nil || r.State != "verified" || r.ValidateFor(x, "remote") != nil {
			t.Fatalf("%s receipt: %+v %v", x.Action, r, e)
		}
		t.Logf("%s %s %s", cfg.Link.Link.Backend, x.Action, r.Detail)
		return r
	}
	check := func() {
		t.Helper()
		o, e := stl.Inspect(ctx, cfg.Link)
		if e != nil || !o.Exact || !o.Present || !o.Owned || o.PassiveLink == nil || o.PassiveLink.MTUBytes == nil || cfg.Link.Link.Native != nil && cfg.Link.Link.Native.MTU != nil && cfg.Link.Link.Native.MTU.Mode == "manual" && *o.PassiveLink.MTUBytes != cfg.Link.Link.Native.MTU.Bytes {
			t.Fatalf("native readback %+v %v", o, e)
		}
		d, e := stl.ResolveRouteAttachment(ctx, cfg.Link.Instance)
		if e != nil || d != o.PassiveLink.Interface {
			t.Fatal("route selection", d, e)
		}
		t.Log("NATIVE_READBACK", o.PassiveLink.Interface, *o.PassiveLink.MTUBytes)
	}
	switch phase {
	case "ensure":
		o, e := stl.Inspect(ctx, cfg.Link)
		if e != nil || o.Present || !o.Exact {
			t.Fatal("fixture not absent", o, e)
		}
		x := c("ensure", "ensure")
		run(x)
		run(x)
		check()
	case "adopt":
		x := c("adopt-read", "inspect")
		x.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		x.Version = x.WireVersion()
		y, err := protocol.InstanceActionFromInspection(x, run(x), "adopt", "adopt")
		if err != nil {
			t.Fatal(err)
		}
		y.Version = y.WireVersion()
		run(y)
		check()
	case "tune-active", "tune-stopped":
		want := protocol.InstanceActive
		if phase == "tune-stopped" {
			want = protocol.InstanceStopped
		}
		tune := func(id string, req protocol.STLTuning) {
			t.Helper()
			x := c(id+"-read", "inspect")
			x.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
			x.Version = x.WireVersion()
			r := run(x)
			if r.DesiredLifecycle != want || r.NativeLifecycle != want {
				t.Fatal("wrong pre-tuning activation", r)
			}
			y, err := protocol.STLTuningFromInspection(x, r, id, req)
			if err != nil {
				t.Fatal(err)
			}
			r = run(y)
			if again := run(y); !again.Equal(r) {
				t.Fatal("tuning replay receipt differs")
			}
			if r.DesiredLifecycle != want || r.NativeLifecycle != want {
				t.Fatal("tuning changed activation", r)
			}
			target, err := y.STLTuningTarget()
			if err != nil {
				t.Fatal(err)
			}
			status, err := j.Status(ctx, target.Key())
			if err != nil || status["managed"] != true || status["desired_lifecycle"] != want || !reflect.DeepEqual(status["spec"], target) {
				t.Fatal("retained tuned intent", status, err)
			}
			cfg.Link = target
			var n int
			if err = j.db.QueryRowContext(ctx, "SELECT count(*) FROM claims WHERE resource=?", target.Key()).Scan(&n); err != nil || n != len(stl.Claims(target)) {
				t.Fatal("managed claim count changed", n, err)
			}
			if want == protocol.InstanceActive {
				check()
			}
			t.Log("STL_NATIVE_TUNING_PASS", cfg.Link.Link.Backend, id, want)
		}
		mtu := func(id, mode string, n int) {
			tune(id, protocol.STLTuning{MTU: &protocol.STLMTUPolicy{Mode: mode, Bytes: n}})
		}
		queue := func(id string, managed bool, n uint32) {
			tune(id, protocol.STLTuning{TXQueue: &protocol.STLTXQueuePolicy{Managed: managed, Packets: n}})
		}
		if phase == "tune-active" {
			mtu("active-mtu-manual", "manual", 1320)
			mtu("active-mtu-auto", "auto", 0)
			mtu("active-mtu-unmanaged", "unmanaged", 0)
			mtu("active-mtu-final", "manual", 1280)
			queue("active-queue-managed", true, 256)
		} else {
			queue("stopped-queue-zero", true, 0)
			mtu("stopped-mtu-manual", "manual", 1280)
			queue("stopped-queue-unmanaged", false, 0)
			queue("stopped-queue-final", true, 128)
		}
		save()
	case "repair":
		x := c("repair", "repair")
		x.RepairRevision = repairToken(t, ctx, j, cfg.Link)
		r := run(x)
		if again := run(x); !again.Equal(r) {
			t.Fatal("repair replay receipt differs")
		}
		// Optional telemetry is unavailable, but the provider's correlated
		// native result remains valid as a management observation.
		unavailable := stl
		unavailable.IP = "/nonexistent-nodrix-fixture-ip"
		o, e := unavailable.Inspect(ctx, cfg.Link)
		if e != nil || !o.Exact || !o.Present || !o.Owned || o.PassiveLink != nil {
			t.Fatal("optional stats became an admission dependency", o, e)
		}
		check()
	case "check":
		check()
	case "stop", "start":
		x := c("inspect-"+phase, "inspect")
		x.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		x.Version = x.WireVersion()
		r := run(x)
		y, e := protocol.InstanceActionFromInspection(x, r, phase, phase)
		if e != nil {
			t.Fatal(e)
		}
		r = run(y)
		run(y)
		if phase == "stop" && r.NativeLifecycle != protocol.InstanceStopped || phase == "start" && r.NativeLifecycle != protocol.InstanceActive {
			t.Fatal(r)
		}
		if phase == "start" {
			check()
		}
	case "retire-wg":
		if cfg.Link.Link.Backend != protocol.STLModeWireGuard {
			t.Fatal("native WireGuard fixture required")
		}
		key := cfg.Link.Link.WireGuard.LocalPublicKey
		// The provider owns durable Remove proof and live/key-absence
		// admission. Reject a mismatched retained local public identity.
		if _, err := stl.RetireWireGuardCredential(ctx, cfg.Link.Instance, cfg.Link.Link.WireGuard.PeerPublicKey); err == nil {
			t.Fatal("foreign public identity retired")
		}
		first, err := stl.RetireWireGuardCredential(ctx, cfg.Link.Instance, key)
		if err != nil || first.Retired == nil || !*first.Retired {
			t.Fatal("exact native key retirement not verified", first, err)
		}
		repeat, err := stl.RetireWireGuardCredential(ctx, cfg.Link.Instance, key)
		if err != nil || repeat.Retired == nil || *repeat.Retired {
			t.Fatal("native already-absent retirement not verified", repeat, err)
		}
		t.Log("STL_NATIVE_WG_RETIRE_REPLAY_PASS")
	case "remove":
		run(c("remove", "remove"))
		o, e := stl.Inspect(ctx, cfg.Link)
		if e != nil || o.Present || !o.Exact {
			t.Fatal("native removal not verified", o, e)
		}
	default:
		t.Fatal("unknown phase")
	}
	if cfg.Link.Link.UsesSTLTuningConfig() {
		assertSQLiteVersion(t, j.db, journalSTLTuning)
	} else if cfg.Link.Link.Backend == protocol.STLModeWireGuard {
		assertSQLiteVersion(t, j.db, journalInstanceLifecycle)
	} else {
		assertSQLiteVersion(t, j.db, journalSTLPlain)
	}
	t.Log("STL_PLAIN_NATIVE_PASS", cfg.Link.Link.Backend, phase)
}
