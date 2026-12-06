// Command stl-wireguard-native is a disposable, mapped-root-only acceptance
// worker. All provider state and effects belong to two private fixture roots
// and network namespaces created by stl-wireguard-native.sh.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

const routedID = "lnk_11111111111111111111111111111111"
const defaultID = "lnk_22222222222222222222222222222222"
const greID = "lnk_33333333333333333333333333333333"
const fixture = "/fixture"

type lab struct {
	ctx  context.Context
	side string
	stl  engine.STL
	j    *agent.Journal
}

func (l lab) local() string {
	if l.side == "a" {
		return "10.231.100.1"
	}
	return "10.231.100.2"
}
func (l lab) peer() string {
	if l.side == "a" {
		return "10.231.100.2"
	}
	return "10.231.100.1"
}
func (l lab) path(name string) string { return filepath.Join(fixture, name) }
func (l lab) execute(id, action string, v protocol.Resource, expected string) error {
	fence := int64(0)
	if v.Engine == "stl" && v.Instance == defaultID {
		fence = 2
	}
	c := protocol.Command{Version: protocol.Version, ID: id, Node: "fixture-" + l.side, Epoch: "fixture-epoch", Actor: "fixture", Action: action, Resource: v, Fence: fence}
	receipt, err := l.j.Execute(l.ctx, c, "remote", nil)
	if err != nil {
		return err
	}
	if receipt.State != expected || !receipt.Match(c) {
		return fmt.Errorf("fixture %s %s outcome %s, expected %s (%s)", action, id, receipt.State, expected, receipt.Detail)
	}
	replayed, err := l.j.Execute(l.ctx, c, "remote", nil)
	if err != nil || !receipt.Equal(replayed) {
		return errors.New("exact journal receipt replay differs")
	}
	return nil
}

// Compare the persisted public protocol representation, including the
// selected incarnation. JSON omitempty makes nil and empty prefix slices
// equivalent for default v3 pairing; native readback remains mandatory.
func samePublicResource(a, b protocol.Resource) bool {
	x, xe := json.Marshal(a)
	y, ye := json.Marshal(b)
	return xe == nil && ye == nil && bytes.Equal(x, y)
}

func (l lab) saved(id string) (protocol.Resource, error) {
	raw, err := os.ReadFile(l.path(id + ".json"))
	if err != nil {
		return protocol.Resource{}, err
	}
	var v protocol.Resource
	if json.Unmarshal(raw, &v) != nil || v.Validate() != nil || v.Instance != id {
		return v, errors.New("invalid fixture public resource")
	}
	return v, nil
}
func (l lab) save(v protocol.Resource) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(l.path(v.Instance+".json"), raw, 0600)
}

// Exercise the shipped CLI rather than calling the provider helpers only.
// All inputs/outputs are selected local fixture files; raw handoff bytes
// are never decoded or emitted by the test worker.
func (l lab) localWG(action string, out any, args ...string) error {
	argv := append([]string{"wireguard-local", "-config", l.path("agent.json"), "-action", action}, args...)
	raw, err := exec.CommandContext(l.ctx, l.path("nodrix"), argv...).Output()
	if err != nil {
		return fmt.Errorf("local WireGuard %s: %w", action, err)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
func (l lab) writeJSON(name string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(l.path(name), raw, 0600)
}
func (l lab) create() error {
	if l.side != "a" {
		return errors.New("creator scope differs")
	}
	for _, id := range []string{routedID, defaultID} {
		c := engine.WireGuardCreate{LinkID: id, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2",
			Local: "10.231.41.1/30", Peer: "10.231.41.2/30", ListenPort: 51911, PeerPort: 51912,
			LocalKeepalive: 0, PeerKeepalive: 17, LocalRoutedPrefixes: []string{l.local() + "/32"}, PeerRoutedPrefixes: []string{l.peer() + "/32"}}
		schema := 5
		if id == defaultID {
			c.Local, c.Peer, c.ListenPort, c.PeerPort = "10.231.42.1/30", "10.231.42.2/30", 51921, 51922
			c.LocalRoutedPrefixes, c.PeerRoutedPrefixes = nil, nil
			schema = 3
		}
		path, request, review := l.path(id+".handoff"), id+".request.json", id+".review.json"
		if err := l.writeJSON(request, c); err != nil {
			return err
		}
		var v, again protocol.Resource
		if err := l.localWG("create", &v, "-request", l.path(request), "-handoff", path); err != nil {
			return err
		}
		var p engine.WireGuardPreview
		if err := l.localWG("preview", &p, "-handoff", path); err != nil {
			return err
		}
		if p.PairingSchema != schema || p.Resource.Link.Local != c.Peer || p.Resource.Link.WireGuard.ListenPort != c.PeerPort ||
			p.Resource.Link.WireGuard.PeerKeepalive != c.LocalKeepalive || v.Link.WireGuard.ProviderIncarnation == "" {
			return errors.New("actual protected sender/recipient public identity differs")
		}
		if err := l.writeJSON(review, p); err != nil {
			return err
		}
		if err := l.localWG("resume", &again, "-handoff", path, "-review", l.path(review)); err != nil || !samePublicResource(v, again) {
			return errors.Join(err, errors.New("sender exact resume changed public identity"))
		}
		other := l.path(id + ".duplicate")
		if err := l.localWG("create", nil, "-request", l.path(request), "-handoff", other); err == nil {
			return errors.New("duplicate creation accepted")
		}
		if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
			return errors.New("duplicate creator published material")
		}
		if err := l.save(v); err != nil {
			return err
		}
		fmt.Printf("WG_LOCAL_CLI_CREATE_RESUME_PASS pairing=%d\n", schema)
	}
	return nil
}

func (l lab) recipient() error {
	if l.side != "b" {
		return errors.New("recipient scope differs")
	}
	for _, id := range []string{routedID, defaultID} {
		path, review := l.path(id+".handoff"), id+".review.json"
		var p engine.WireGuardPreview
		if err := l.localWG("preview", &p, "-handoff", path); err != nil {
			return err
		}
		bad := p
		bad.Confirmation = protocol.Digest([]byte("different review"))
		if err := l.writeJSON(review, bad); err != nil {
			return err
		}
		if err := l.localWG("import", nil, "-handoff", path, "-review", l.path(review)); err == nil {
			return errors.New("changed confirmation admitted")
		}
		if err := l.writeJSON(review, p); err != nil {
			return err
		}
		var v, again protocol.Resource
		if err := l.localWG("import", &v, "-handoff", path, "-review", l.path(review)); err != nil {
			return err
		}
		if err := l.localWG("import", &again, "-handoff", path, "-review", l.path(review)); err != nil || !samePublicResource(v, again) {
			return errors.Join(err, errors.New("exact recipient replay changed public identity"))
		}
		if err := l.save(v); err != nil {
			return err
		}
		fmt.Printf("WG_LOCAL_CLI_IMPORT_REPLAY_PASS pairing=%d\n", p.PairingSchema)
	}
	return nil
}

// One pair traverses the actual installed-program local Agent socket
// workflow. The other retains the independent central adoption test.
// No worker opens the live daemon's SQLite journal.
func (l lab) adoptLocal() (err error) {
	var actual protocol.Resource
	if err = l.localWG("observe", &actual, "-link", defaultID); err != nil {
		return err
	}
	expected, err := l.saved(defaultID)
	if err != nil || !samePublicResource(actual, expected) {
		return errors.Join(err, errors.New("local observe differs from protected pairing"))
	}
	log, err := os.OpenFile(l.path("local-agent.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	daemon := exec.CommandContext(l.ctx, l.path("nodrix"), "agent", "-config", l.path("agent.json"))
	daemon.Stdout, daemon.Stderr = log, log
	if err = daemon.Start(); err != nil {
		return err
	}
	defer func() {
		signalErr := daemon.Process.Signal(syscall.SIGTERM)
		err = errors.Join(err, signalErr, daemon.Wait())
	}()
	socket := l.path("agent.sock")
	for {
		conn, e := net.DialTimeout("unix", socket, time.Second)
		if e == nil {
			conn.Close()
			break
		}
		select {
		case <-l.ctx.Done():
			return l.ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	call := func(action, id string, fence int64, out any) error {
		return l.localWG(action, out, "-resource", l.path(defaultID+".json"), "-operation", id, "-fence", strconv.FormatInt(fence, 10))
	}
	// A mis-selected config pointing to a different Agent identity on
	// the same socket must be rejected before even creating a journal row.
	rawConfig, err := os.ReadFile(l.path("agent.json"))
	if err != nil {
		return err
	}
	var wrong map[string]any
	if err = json.Unmarshal(rawConfig, &wrong); err != nil {
		return err
	}
	wrong["node"] = "wrong-fixture-node"
	if err = l.writeJSON("wrong-agent.json", wrong); err != nil {
		return err
	}
	wrongCommand := exec.CommandContext(l.ctx, l.path("nodrix"), "wireguard-local", "-config", l.path("wrong-agent.json"), "-action", "takeover", "-resource", l.path(defaultID+".json"), "-operation", "wrong-node", "-fence", "0")
	if err = wrongCommand.Run(); err == nil {
		return errors.New("wrong selected Agent identity admitted")
	}
	// Existing initial fence must still be zero for the right selection.
	if err = call("adopt", "local-no-takeover", 0, nil); err == nil {
		return errors.New("CLI adoption bypassed existing local takeover")
	}
	var takeover, adopt, replay, release protocol.Receipt
	if err = call("takeover", "local-takeover", 0, &takeover); err != nil || takeover.CurrentFence != 1 || !takeover.LocalAuthority {
		return errors.Join(err, errors.New("takeover receipt differs"))
	}
	if err = call("adopt", "local-adopt", 1, &adopt); err != nil || adopt.Observed != "present" || !adopt.LocalAuthority {
		return errors.Join(err, errors.New("adopt receipt differs"))
	}
	if err = call("adopt", "local-adopt", 1, &replay); err != nil || !adopt.Equal(replay) {
		return errors.Join(err, errors.New("local exact receipt replay differs"))
	}
	if err = call("release", "local-release", 1, &release); err != nil || release.CurrentFence != 2 || release.LocalAuthority || release.Observed != "present" {
		return errors.Join(err, errors.New("release receipt differs"))
	}
	raw, err := exec.CommandContext(l.ctx, l.path("nodrix"), "ops", "-socket", socket, "-resource", "stl:"+defaultID, "local-resource").Output()
	var state struct {
		Fence   int64
		Local   bool `json:"local_authority"`
		Managed bool
		Spec    protocol.Resource
	}
	if err != nil || json.Unmarshal(raw, &state) != nil || state.Fence != 2 || state.Local || !state.Managed || !samePublicResource(state.Spec, actual) {
		return errors.Join(err, errors.New("actual local Journal ownership readback differs"))
	}
	fmt.Printf("WG_LOCAL_CLI_ADOPTION_RELEASE_PASS side=%s\n", l.side)
	return nil
}
func (l lab) address() protocol.Resource {
	return protocol.Resource{Engine: "address", Instance: "logical", Address: &protocol.LogicalAddress{IP: l.local()}}
}
func (l lab) route(which string) protocol.Resource {
	id, metric := routedID, uint32(100)
	if which == "gre" {
		id, metric = greID, 200
	}
	return protocol.Resource{Engine: "route", Instance: "route-" + which, Route: &protocol.RouteBinding{
		AttachmentRef: &protocol.AttachmentRef{Engine: "stl", Instance: id}, Source: l.local(), Destination: l.peer(), Metric: &metric}}
}
func (l lab) gre() protocol.Resource {
	link := &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.231.43.1/30", Peer: "10.231.43.2/30"}
	if l.side == "b" {
		link.UnderlayLocal, link.UnderlayPeer = link.UnderlayPeer, link.UnderlayLocal
		link.Local, link.Peer = link.Peer, link.Local
	}
	return protocol.Resource{Engine: "stl", Instance: greID, Link: link}
}

func (l lab) adopt() error {
	for _, id := range []string{routedID, defaultID} {
		v, err := l.saved(id)
		if err != nil {
			return err
		}
		// Routed pair exercises central adoption; the parallel default
		// pair has passed the actual local socket and returned its fence.
		if id == routedID {
			if err = l.execute("unowned-"+id, "ensure", v, "rejected"); err != nil {
				return err
			}
			if err = l.execute("adopt-"+id, "adopt", v, "verified"); err != nil {
				return err
			}
		} else {
			stale := protocol.Command{Version: protocol.Version, ID: "stale-central-default", Node: "fixture-" + l.side, Epoch: "fixture-epoch", Actor: "fixture", Action: "ensure", Resource: v, Fence: 0}
			receipt, e := l.j.Execute(l.ctx, stale, "remote", nil)
			if e != nil || receipt.State != "rejected" || receipt.CurrentFence != 2 || !receipt.Match(stale) {
				return errors.Join(e, errors.New("local release failed to invalidate old central fence"))
			}
		}
		if err = l.execute("inspect-"+id, "inspect", v, "verified"); err != nil {
			return err
		}
		if err = l.execute("ensure-"+id, "ensure", v, "verified"); err != nil {
			return err
		}
	}
	if err := l.execute("create-gre", "ensure", l.gre(), "verified"); err != nil {
		return err
	}
	if err := l.execute("create-address", "ensure", l.address(), "verified"); err != nil {
		return err
	}
	if err := l.execute("create-route-gre", "ensure", l.route("gre"), "verified"); err != nil {
		return err
	}
	if err := l.execute("create-route-wg", "ensure", l.route("wg"), "verified"); err != nil {
		return err
	}
	// A selected destination outside the actual AllowedIPs cannot be
	// qualified by the existence of a WireGuard device alone.
	bad := l.route("wg")
	bad.Instance = "wrong-destination"
	bad.Route.Destination = "10.231.100.3"
	if err := l.execute("unroutable-wg", "ensure", bad, "rejected"); err != nil {
		return err
	}
	// Existing logical dependencies prevent tearing down a provider
	// before its own routes. No host-side forced cascade.
	v, err := l.saved(routedID)
	if err != nil {
		return err
	}
	if err = l.execute("dependent-denial", "remove", v, "rejected"); err != nil {
		return err
	}
	fmt.Println("WG_JOURNAL_ADOPTION_AND_ROUTE_PASS")
	return nil
}

func (l lab) selectRoute(which, tag string) error {
	v := l.route("wg")
	action := "ensure"
	if which == "gre" {
		action = "remove"
	}
	return l.execute("select-"+tag, action, v, "verified")
}

func (l lab) selected(which string) error {
	id := routedID
	if which == "gre" {
		id = greID
	}
	device, err := l.stl.ResolveRouteAttachment(l.ctx, id)
	if err != nil {
		return err
	}
	raw, err := exec.CommandContext(l.ctx, "/usr/sbin/ip", "-j", "-4", "route", "get", l.peer(), "from", l.local()).Output()
	if err != nil {
		return err
	}
	var rows []struct {
		Dev string `json:"dev"`
	}
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 1 || rows[0].Dev != device {
		return errors.New("actual source-bound FIB selection differs")
	}
	fmt.Printf("WG_NATIVE_FIB_PASS side=%s selected=%s\n", l.side, which)
	return nil
}

func (l lab) counters() error {
	type counters struct{ RX, TX uint64 }
	out := map[string]counters{}
	for _, id := range []string{routedID, greID, defaultID} {
		var v protocol.Resource
		var err error
		if id == greID {
			v = l.gre()
		} else {
			v, err = l.saved(id)
		}
		if err != nil {
			return err
		}
		o, err := l.stl.Inspect(l.ctx, v)
		if err != nil {
			return err
		}
		if !o.Exact || o.PassiveLink == nil || o.PassiveLink.Ingress.Bytes == nil || o.PassiveLink.Egress.Bytes == nil {
			return errors.New("actual native counter evidence unavailable")
		}
		out[id] = counters{*o.PassiveLink.Ingress.Bytes, *o.PassiveLink.Egress.Bytes}
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// Independent lifecycle phases use only this fixture's default WG and
// an additional unshared GRE link; the routed sibling is observed before
// and after. The outer script runs the two phases in separate processes.
func (l lab) lifecycle(resume bool) error {
	wg, err := l.saved(defaultID)
	if err != nil {
		return err
	}
	gre := l.gre()
	gre.Instance = "lnk_44444444444444444444444444444444"
	// Distinguish the real GRE receive claim from the existing keyless sibling.
	key := uint32(0x4e445852)
	gre.Link.Key = &key
	gre.Link.Local, gre.Link.Peer = "10.231.44.1/30", "10.231.44.2/30"
	if l.side == "b" {
		gre.Link.Local, gre.Link.Peer = gre.Link.Peer, gre.Link.Local
	}
	sibling, err := l.saved(routedID)
	if err != nil {
		return err
	}
	before, err := l.stl.ObserveInstance(l.ctx, sibling)
	if err != nil || before.State != protocol.InstanceActive || !before.Owned {
		return errors.Join(err, errors.New("unrelated routed sibling not active"))
	}
	if !resume {
		if err = l.execute("lifecycle-create-gre", "ensure", gre, "verified"); err != nil {
			return err
		}
	}
	for _, v := range []protocol.Resource{wg, gre} {
		fence := int64(0)
		if v.Instance == defaultID {
			fence = 2
		}
		command := func(id, action string) protocol.Command {
			return protocol.Command{Version: protocol.Version, ID: "lifecycle-" + v.Instance + "-" + id, Node: "fixture-" + l.side, Epoch: "fixture-epoch", Actor: "fixture", Action: action, Resource: v, Fence: fence}
		}
		run := func(c protocol.Command, want string) (protocol.Receipt, error) {
			r, e := l.j.Execute(l.ctx, c, "remote", nil)
			if e != nil || r.State != want || r.ValidateFor(c, "remote") != nil {
				return r, errors.Join(e, fmt.Errorf("native lifecycle %s expected %s: %s (%s)", c.Action, want, r.State, r.Detail))
			}
			replay, e := l.j.Execute(l.ctx, c, "remote", nil)
			if e != nil || !replay.Equal(r) {
				return r, errors.Join(e, errors.New("native lifecycle replay changed receipt"))
			}
			return r, nil
		}
		inspect := func(id string) (protocol.Command, protocol.Receipt, error) {
			c := command(id, "inspect")
			c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
			c.Version = c.WireVersion()
			r, e := run(c, "verified")
			return c, r, e
		}
		action := func(id, a, want, desired, native string) (protocol.Receipt, error) {
			c, r, e := inspect(id + "-read")
			if e != nil {
				return r, e
			}
			cmd, e := protocol.InstanceActionFromInspection(c, r, command(id, a).ID, a)
			if e != nil {
				return r, e
			}
			got, e := run(cmd, want)
			if e != nil {
				return got, e
			}
			if got.DesiredLifecycle != desired || got.NativeLifecycle != native {
				return got, fmt.Errorf("unexpected lifecycle projection: %s / %s", got.DesiredLifecycle, got.NativeLifecycle)
			}
			if got.NativeInstanceIdentity != r.NativeInstanceIdentity {
				return got, errors.New("selected native identity changed")
			}
			return got, nil
		}
		if !resume {
			if _, e := action("stop", "stop", "verified", protocol.InstanceStopped, protocol.InstanceStopped); e != nil {
				return e
			}
			continue
		}
		_, r, e := inspect("reopen")
		if e != nil {
			return e
		}
		if r.DesiredLifecycle != protocol.InstanceStopped || r.NativeLifecycle != protocol.InstanceStopped {
			return errors.New("paused state lost across actual worker/Journals")
		}
		if _, e = run(command("ensure-stopped", "ensure"), "rejected"); e != nil {
			return e
		}
		if _, e = action("detach", "detach", "verified", protocol.InstanceDetached, protocol.InstanceStopped); e != nil {
			return e
		}
		if _, e = action("adopt", "adopt", "verified", protocol.InstanceStopped, protocol.InstanceStopped); e != nil {
			return e
		}
		if _, e = action("start", "start", "verified", protocol.InstanceActive, protocol.InstanceActive); e != nil {
			return e
		}
		if _, e = action("restart", "restart", "verified", protocol.InstanceActive, protocol.InstanceActive); e != nil {
			return e
		}
		// A final stopped GRE removal exercises the separate native
		// removal path; the parallel WG remains managed and active.
		if v.Instance == gre.Instance {
			if _, e = action("stop-for-removal", "stop", "verified", protocol.InstanceStopped, protocol.InstanceStopped); e != nil {
				return e
			}
			if _, e = run(command("remove", "remove"), "verified"); e != nil {
				return e
			}
			o, e := l.stl.ObserveInstance(l.ctx, v)
			if e != nil || o.State != protocol.InstanceAbsent {
				return errors.Join(e, errors.New("stopped native removal not verified"))
			}
		}
		fmt.Printf("STL_INSTANCE_LIFECYCLE_PASS mode=%s native=%s\n", v.Link.Backend, v.Instance)
	}
	after, err := l.stl.ObserveInstance(l.ctx, sibling)
	if err != nil || before != after {
		return errors.Join(err, errors.New("unrelated sibling lifecycle changed"))
	}
	if !resume {
		fmt.Println("STL_NATIVE_PAUSE_RETAINED")
	}
	return nil
}

func (l lab) repair() error {
	v, err := l.saved(routedID)
	if err != nil {
		return err
	}
	// Routes are removed before the intentionally simulated loss.
	// Only this fixture's exact positively identified interface is affected.
	if err = l.execute("repair-route-remove", "remove", l.route("wg"), "verified"); err != nil {
		return err
	}
	o, err := l.stl.Inspect(l.ctx, v)
	if err != nil || !o.Exact || o.PassiveLink == nil {
		return errors.Join(err, errors.New("selected fixture device absent"))
	}
	if err = exec.CommandContext(l.ctx, "/usr/sbin/ip", "link", "del", "dev", o.PassiveLink.Interface).Run(); err != nil {
		return err
	}
	// Reuse the existing managed Ensure path: original provider State
	// and key are used; no second protected creation is permitted.
	if err = l.execute("repair-managed", "ensure", v, "verified"); err != nil {
		return err
	}
	after, err := l.stl.ReadWireGuardResource(l.ctx, routedID)
	if err != nil || !samePublicResource(v, after) {
		return errors.Join(err, errors.New("repaired public identity differs"))
	}
	if err = l.execute("repair-route-restore", "ensure", l.route("wg"), "verified"); err != nil {
		return err
	}
	fmt.Println("WG_NATIVE_MANAGED_REPAIR_PASS")
	return nil
}

func (l lab) cleanup() error {
	for _, which := range []string{"wg", "gre"} {
		if err := l.execute("cleanup-route-"+which, "remove", l.route(which), "verified"); err != nil {
			return err
		}
	}
	if err := l.execute("cleanup-address", "remove", l.address(), "verified"); err != nil {
		return err
	}
	v, err := l.saved(routedID)
	if err != nil {
		return err
	}
	if err = l.execute("cleanup-routed", "remove", v, "verified"); err != nil {
		return err
	}
	parallel, err := l.saved(defaultID)
	if err != nil {
		return err
	}
	current, err := l.stl.ReadWireGuardResource(l.ctx, defaultID)
	if err != nil || !samePublicResource(parallel, current) {
		return errors.Join(err, errors.New("parallel default WireGuard changed"))
	}
	fmt.Println("WG_PARALLEL_DEFAULT_PRESERVED")
	if err = l.execute("cleanup-default", "remove", parallel, "verified"); err != nil {
		return err
	}
	if err = l.execute("cleanup-gre", "remove", l.gre(), "verified"); err != nil {
		return err
	}
	for _, v := range []protocol.Resource{v, parallel, l.gre()} {
		o, err := l.stl.Inspect(l.ctx, v)
		if err != nil || o.Present || !o.Exact {
			return errors.Join(err, errors.New("scoped provider absence not verified"))
		}
	}
	fmt.Println("WG_SCOPED_CLEANUP_PASS")
	return nil
}

// Real application payloads: receiver independently compares request bytes,
// sends distinct response bytes, and sender compares the exact response.
// Two sockets deliberately use source/destination logical addresses.
func (l lab) traffic(receiver bool, label string) error {
	request := bytes.Repeat([]byte("nodrix-fixture-request-"), 48)
	response := bytes.Repeat([]byte("nodrix-fixture-reply-"), 37)
	deadline := time.Now().Add(20 * time.Second)
	if receiver {
		tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(l.local()), Port: 38080})
		if err != nil {
			return err
		}
		defer tcp.Close()
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(l.local()), Port: 38081})
		if err != nil {
			return err
		}
		defer udp.Close()
		tcp.SetDeadline(deadline)
		udp.SetDeadline(deadline)
		if err = os.WriteFile(l.path("ready-"+label), []byte("ready\n"), 0600); err != nil {
			return err
		}
		c, err := tcp.AcceptTCP()
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(deadline)
		if c.RemoteAddr().(*net.TCPAddr).IP.String() != l.peer() {
			return errors.New("unexpected TCP source")
		}
		got := make([]byte, len(request))
		if _, err = io.ReadFull(c, got); err != nil || !bytes.Equal(got, request) {
			return errors.Join(err, errors.New("TCP request differs"))
		}
		if _, err = c.Write(response); err != nil {
			return err
		}
		buf := make([]byte, 2048)
		n, addr, err := udp.ReadFromUDP(buf)
		if err != nil || addr.IP.String() != l.peer() || !bytes.Equal(buf[:n], request) {
			return errors.Join(err, errors.New("UDP request differs"))
		}
		if _, err = udp.WriteToUDP(response, addr); err != nil {
			return err
		}
		fmt.Printf("WG_APPLICATION_RECEIVER_PASS side=%s\n", l.side)
		return nil
	}
	d := net.Dialer{Deadline: deadline, LocalAddr: &net.TCPAddr{IP: net.ParseIP(l.local())}}
	c, err := d.DialContext(l.ctx, "tcp4", net.JoinHostPort(l.peer(), "38080"))
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(deadline)
	if _, err = c.Write(request); err != nil {
		return err
	}
	got := make([]byte, len(response))
	if _, err = io.ReadFull(c, got); err != nil || !bytes.Equal(got, response) {
		return errors.Join(err, errors.New("TCP response differs"))
	}
	d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(l.local())}
	u, err := d.DialContext(l.ctx, "udp4", net.JoinHostPort(l.peer(), "38081"))
	if err != nil {
		return err
	}
	defer u.Close()
	u.SetDeadline(deadline)
	if _, err = u.Write(request); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, err := u.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], response) {
		return errors.Join(err, errors.New("UDP response differs"))
	}
	fmt.Printf("WG_APPLICATION_SENDER_PASS side=%s\n", l.side)
	return nil
}

func run() error {
	phase := flag.String("phase", "", "")
	side := flag.String("side", "", "")
	digest := flag.String("sha256", "", "")
	which := flag.String("select", "", "")
	label := flag.String("label", "", "")
	flag.Parse()
	// Refuse actual host-root execution. The shell fixture passes the
	// verified, distinct namespace inode and an owned private root marker.
	if os.Geteuid() != 0 || (*side != "a" && *side != "b") || !protocol.ValidDigest(*digest) {
		return errors.New("private mapped-root fixture required")
	}
	raw, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return err
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 || fields[0] != "0" || fields[1] == "0" || fields[2] != "1" {
		return errors.New("not a single unprivileged mapped-root namespace")
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil || ns != os.Getenv("NODRIX_WG_FIXTURE_NETNS") {
		return errors.New("selected private network namespace differs")
	}
	marker, err := os.ReadFile(filepath.Join(fixture, "owner"))
	if err != nil || strings.TrimSpace(string(marker)) != os.Getenv("NODRIX_WG_FIXTURE_OWNER") || len(strings.TrimSpace(string(marker))) == 0 {
		return errors.New("private fixture root identity differs")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s := engine.STL{Binary: "/usr/local/bin/stl", IP: "/usr/sbin/ip", Digest: *digest}
	l := lab{ctx: ctx, side: *side, stl: s}
	switch *phase {
	case "create":
		return l.create()
	case "import":
		return l.recipient()
	case "adopt-local":
		return l.adoptLocal()
	case "counters":
		return l.counters()
	case "verify-fib":
		return l.selected(*which)
	case "receive", "send":
		return l.traffic(*phase == "receive", *label)
	}
	reg := engine.Registry{"stl": s, "address": engine.LogicalAddress{IP: s.IP}}
	reg["route"] = engine.NewRouteBinding(s.IP, reg)
	j, err := agent.Open(ctx, filepath.Join(fixture, "journal.db"), "fixture-"+*side, "fixture-epoch", reg)
	if err != nil {
		return err
	}
	defer j.Close()
	l.j = j
	switch *phase {
	case "adopt":
		return l.adopt()
	case "route":
		return l.selectRoute(*which, *label)
	case "lifecycle-stop":
		return l.lifecycle(false)
	case "lifecycle-resume":
		return l.lifecycle(true)
	case "repair":
		return l.repair()
	case "cleanup":
		return l.cleanup()
	default:
		return errors.New("unknown fixture phase " + strconv.Quote(*phase))
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
