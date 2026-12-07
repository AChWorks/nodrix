// Command stl-wireguard-native is a disposable, mapped-root-only acceptance
// worker. All provider state and effects belong to two private fixture roots
// and network namespaces created by stl-wireguard-native.sh.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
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
	ctx          context.Context
	side         string
	fleetPrimary string
	stl          engine.STL
	j            *agent.Journal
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
	// Exercise the actual guided operator against the running native
	// Agent, while the explicitly selected local authority is retained.
	// This uses the existing menu/API, not direct Journal access.
	if l.side == "a" {
		if err = l.guidedNativeLifecycle(actual, socket); err != nil {
			return err
		}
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

// Actual EN/FA line-mode console through the selected Unix peer, with
// native readback and independent sibling checks. Full-screen entry
// behavior is separately covered by the existing PTY fixture.
func (l lab) guidedNativeLifecycle(v protocol.Resource, socket string) error {
	sibling, err := l.saved(routedID)
	if err != nil {
		return err
	}
	before, err := l.stl.ObserveInstance(l.ctx, sibling)
	if err != nil || before.State != protocol.InstanceActive {
		return errors.Join(err, errors.New("guided sibling not active"))
	}
	read := func() (engine.InstanceObservation, error) { return l.stl.ObserveInstance(l.ctx, v) }
	initial, err := read()
	if err != nil || initial.State != protocol.InstanceActive || !initial.Owned {
		return errors.Join(err, errors.New("guided selected instance not active"))
	}
	type projection struct {
		Fence   int64
		Managed bool
		Local   bool   `json:"local_authority"`
		Desired string `json:"desired_lifecycle"`
	}
	state := func() (projection, error) {
		var p projection
		raw, e := exec.CommandContext(l.ctx, l.path("nodrix"), "ops", "-socket", socket, "-resource", v.Key(), "local-resource").Output()
		if e != nil {
			return p, e
		}
		e = json.Unmarshal(raw, &p)
		return p, e
	}
	run := func(lang, action, confirmation, wantDesired, wantNative string, managed, canceled bool) error {
		c := exec.CommandContext(l.ctx, l.path("nodrix"), "tui", "-role", "agent", "-socket", socket, "-plain", "-lang", lang)
		lines := []string{"3", "2", "4", v.Key(), "fixture-" + l.side, "fixture-epoch", "yes", action, confirmation}
		if lang == "fa" {
			lines[0], lines[1], lines[2], lines[6] = "۳", "۲", "۴", "بله"
		}
		if !canceled {
			lines = append(lines, "")
		}
		lines = append(lines, "0", "0", "0", "")
		c.Stdin = strings.NewReader(strings.Join(lines, "\n"))
		raw, e := c.CombinedOutput()
		if e != nil {
			return fmt.Errorf("guided local lifecycle %s: %w", action, e)
		}
		// The TUI can return to its menu after an unsuccessful action,
		// so exit zero alone never establishes acceptance.
		if !bytes.Contains(raw, []byte("native_instance_revision")) || !bytes.Contains(raw, []byte("lifecycle_revision")) {
			return errors.New("guided lifecycle did not show exact native selection")
		}
		if canceled {
			if !bytes.Contains(raw, []byte("Canceled; no new action requested.")) && !bytes.Contains(raw, []byte("لغو شد؛ عملیات جدیدی درخواست نشد.")) {
				return errors.New("guided cancel not observed")
			}
		}
		p, e := state()
		if e != nil || p.Fence != 1 || !p.Local || p.Managed != managed || p.Desired != wantDesired {
			return errors.Join(e, fmt.Errorf("guided lifecycle %s did not retain expected local intent: %+v", action, p))
		}
		o, e := read()
		if e != nil || !o.Owned || o.Identity != initial.Identity || o.State != wantNative {
			return errors.Join(e, fmt.Errorf("guided lifecycle %s native readback differs: %+v", action, o))
		}
		after, e := l.stl.ObserveInstance(l.ctx, sibling)
		if e != nil || after != before {
			return errors.Join(e, errors.New("guided lifecycle changed sibling"))
		}
		fmt.Printf("WG_GUIDED_LOCAL_LIFECYCLE_PASS lang=%s action=%s canceled=%t native=%s\n", lang, action, canceled, wantNative)
		return nil
	}
	if err = run("fa", "stop", "خیر", protocol.InstanceActive, protocol.InstanceActive, true, true); err != nil {
		return err
	}
	if after, e := read(); e != nil || after != initial {
		return errors.Join(e, errors.New("canceled operator operation changed activation"))
	}
	if err = run("en", "stop", "yes", protocol.InstanceStopped, protocol.InstanceStopped, true, false); err != nil {
		return err
	}
	if err = run("fa", "detach", "بله", protocol.InstanceDetached, protocol.InstanceStopped, false, false); err != nil {
		return err
	}
	if err = run("en", "adopt", "yes", protocol.InstanceStopped, protocol.InstanceStopped, true, false); err != nil {
		return err
	}
	if err = run("fa", "start", "بله", protocol.InstanceActive, protocol.InstanceActive, true, false); err != nil {
		return err
	}
	return run("en", "restart", "yes", protocol.InstanceActive, protocol.InstanceActive, true, false)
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
	return l.trafficBetween(receiver, label, l.local(), l.peer(), 38080, "WG")
}

func (l lab) trafficBetween(receiver bool, label, local, peer string, port int, prefix string) error {
	request := bytes.Repeat([]byte("nodrix-fixture-request-"+label+"-"), 24)
	response := bytes.Repeat([]byte("nodrix-fixture-reply-"+label+"-"), 19)
	deadline := time.Now().Add(20 * time.Second)
	if receiver {
		tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(local), Port: port})
		if err != nil {
			return err
		}
		defer tcp.Close()
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(local), Port: port + 1})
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
		if c.RemoteAddr().(*net.TCPAddr).IP.String() != peer {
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
		if err != nil || addr.IP.String() != peer || !bytes.Equal(buf[:n], request) {
			return errors.Join(err, errors.New("UDP request differs"))
		}
		if _, err = udp.WriteToUDP(response, addr); err != nil {
			return err
		}
		fmt.Printf("%s_APPLICATION_RECEIVER_PASS side=%s peer=%s\n", prefix, l.side, peer)
		return nil
	}
	d := net.Dialer{Deadline: deadline, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	c, err := d.DialContext(l.ctx, "tcp4", net.JoinHostPort(peer, strconv.Itoa(port)))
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
	d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(local)}
	u, err := d.DialContext(l.ctx, "udp4", net.JoinHostPort(peer, strconv.Itoa(port+1)))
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
	fmt.Printf("%s_APPLICATION_SENDER_PASS side=%s peer=%s\n", prefix, l.side, peer)
	return nil
}

// The six-node fixture is a star, not a production topology or peer
// limit. Each spoke has a unique underlay, overlay and logical address.
// The hub shares one logical address and five exact native route slots.
func (l lab) fleetLogical(side string) string {
	return fmt.Sprintf("10.232.100.%d", int(side[0]-'a')+1)
}
func (l lab) fleetAddress() protocol.Resource {
	return protocol.Resource{Engine: "address", Instance: "fleet-logical", Address: &protocol.LogicalAddress{IP: l.fleetLogical(l.side)}}
}
func (l lab) fleetPeers() []int {
	if l.side == "a" {
		return []int{1, 2, 3, 4, 5}
	}
	return []int{int(l.side[0] - 'a')}
}
func (l lab) fleetLink(n int, alternate bool) protocol.Resource {
	base := 232
	key := uint32(0)
	id := "lnk_" + protocol.Digest([]byte(fmt.Sprintf("fleet-primary-%d", n)))[:32]
	v := &protocol.Link{Backend: "gre", UnderlayLocal: fmt.Sprintf("192.0.2.%d", 4*n+1), UnderlayPeer: fmt.Sprintf("192.0.2.%d", 4*n+2)}
	// Vary only the selected primary. Every other peer and the
	// same-peer alternate retain their independent GRE attachment.
	if n == 1 && !alternate {
		v.Backend = l.fleetPrimary
		if v.Backend == protocol.STLModeGREFou {
			key = 0x4e445847
			v.Key, v.UDPPort = &key, 55347
		}
	}
	if alternate {
		base = 233
		key = 0x4e445846
		v.Key = &key
		id = "lnk_" + protocol.Digest([]byte(fmt.Sprintf("fleet-standby-%d", n)))[:32]
	}
	v.Local = fmt.Sprintf("10.%d.%d.1/30", base, n)
	v.Peer = fmt.Sprintf("10.%d.%d.2/30", base, n)
	if l.side != "a" {
		v.Local, v.Peer = v.Peer, v.Local
		v.UnderlayLocal, v.UnderlayPeer = v.UnderlayPeer, v.UnderlayLocal
	}
	return protocol.Resource{Engine: "stl", Instance: id, Link: v}
}
func (l lab) fleetRoute(n int, alternate bool) protocol.Resource {
	v := l.fleetLink(n, alternate)
	id := fmt.Sprintf("fleet-route-%d", n)
	metric := uint32(100)
	if alternate {
		id += "-standby"
		metric = 200
	}
	peer := string(rune('a' + n))
	if l.side != "a" {
		peer = "a"
	}
	return protocol.Resource{Engine: "route", Instance: id, Route: &protocol.RouteBinding{AttachmentRef: &protocol.AttachmentRef{Engine: v.Engine, Instance: v.Instance}, Source: l.fleetLogical(l.side), Destination: l.fleetLogical(peer), Metric: &metric}}
}
func (l lab) fleetExecute(id, action string, v protocol.Resource) error {
	return l.execute("fleet-"+id+"-"+v.Instance, action, v, "verified")
}
func (l lab) fleetCreate() error {
	if e := l.fleetExecute("create", "ensure", l.fleetAddress()); e != nil {
		return e
	}
	for _, n := range l.fleetPeers() {
		for _, alternate := range []bool{false, true} {
			if alternate && n != 1 {
				continue
			}
			for _, v := range []protocol.Resource{l.fleetLink(n, alternate), l.fleetRoute(n, alternate)} {
				if e := l.fleetExecute("create", "ensure", v); e != nil {
					return e
				}
			}
		}
	}
	if e := l.execute("fleet-dependent-address", "remove", l.fleetAddress(), "rejected"); e != nil {
		return e
	}
	fmt.Printf("FLEET_CREATE_PASS side=%s peers=%d primary=%s\n", l.side, len(l.fleetPeers()), l.fleetPrimary)
	return nil
}
func (l lab) fleetFIB(n int, alternate bool) error {
	v := l.fleetRoute(n, alternate)
	device, e := l.stl.ResolveRouteDestination(l.ctx, v.Route.Attachment().Instance, v.Route.Destination)
	if e != nil {
		return e
	}
	raw, e := exec.CommandContext(l.ctx, "/usr/sbin/ip", "-j", "-4", "route", "get", v.Route.Destination, "from", v.Route.Source).Output()
	if e != nil {
		return e
	}
	var rows []struct {
		Dev string `json:"dev"`
	}
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 1 || rows[0].Dev != device {
		return errors.New("fleet source-bound FIB selection differs")
	}
	fmt.Printf("FLEET_FIB_PASS side=%s peer=%d alternate=%t\n", l.side, n, alternate)
	return nil
}
func (l lab) fleetAction(id, action string, v protocol.Resource, desired, native string) error {
	c := protocol.Command{Version: protocol.CommandInstanceLifecycleVersion, ID: "fleet-" + id + "-read", Node: "fixture-" + l.side, Epoch: "fixture-epoch", Actor: "fixture", Action: "inspect", Resource: v, InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}
	r, e := l.j.Execute(l.ctx, c, "remote", nil)
	if e != nil || r.State != "verified" || r.ValidateFor(c, "remote") != nil {
		return errors.Join(e, fmt.Errorf("fleet lifecycle inspect: %s", r.Detail))
	}
	c, e = protocol.InstanceActionFromInspection(c, r, "fleet-"+id, action)
	if e != nil {
		return e
	}
	got, e := l.j.Execute(l.ctx, c, "remote", nil)
	if e != nil || got.State != "verified" || got.ValidateFor(c, "remote") != nil || got.DesiredLifecycle != desired || got.NativeLifecycle != native || got.NativeInstanceIdentity != r.NativeInstanceIdentity {
		return errors.Join(e, fmt.Errorf("fleet lifecycle %s: %s %s %s", action, got.Detail, got.DesiredLifecycle, got.NativeLifecycle))
	}
	replay, e := l.j.Execute(l.ctx, c, "remote", nil)
	if e != nil || !replay.Equal(got) {
		return errors.Join(e, errors.New("fleet exact lifecycle replay differs"))
	}
	return nil
}
func (l lab) fleetLifecycle(resume bool) error {
	if l.side != "a" && l.side != "b" {
		return errors.New("select fixture peer one only")
	}
	v := l.fleetLink(1, false)
	if !resume {
		if e := l.fleetExecute("withdraw", "remove", l.fleetRoute(1, false)); e != nil {
			return e
		}
		// A fixture-local admin-down changes actual activation without
		// changing the provider's saved-intent revision. Exact selection
		// must distinguish that observation, not silently reuse it.
		before, e := l.stl.ObserveInstance(l.ctx, v)
		if e != nil || before.State != protocol.InstanceActive {
			return errors.Join(e, errors.New("fleet native activation unavailable"))
		}
		device, e := l.stl.ResolveRouteAttachment(l.ctx, v.Instance)
		if e != nil {
			return e
		}
		if e = exec.CommandContext(l.ctx, "/usr/sbin/ip", "link", "set", "dev", device, "down").Run(); e != nil {
			return e
		}
		drift, e := l.stl.ObserveInstance(l.ctx, v)
		if e != nil || drift.State != protocol.InstanceDrifted || drift.Identity != before.Identity {
			return errors.Join(e, errors.New("fleet actual activation drift not distinguished"))
		}
		if drift.Revision == before.Revision {
			return errors.New("fleet actual activation changed without revising selected native observation")
		}
		if e = l.stl.ChangeInstance(l.ctx, v, "stop", before); !engine.IsNoEffect(e) {
			return errors.Join(e, errors.New("stale native activation selection accepted"))
		}
		fmt.Println("FLEET_NATIVE_ACTIVATION_DRIFT_PASS")
		if e := l.fleetAction("stop", "stop", v, protocol.InstanceStopped, protocol.InstanceStopped); e != nil {
			return e
		}
		if e := l.execute("fleet-ensure-stopped", "ensure", v, "rejected"); e != nil {
			return e
		}
		return l.fleetFIB(1, true)
	}
	o, e := l.stl.ObserveInstance(l.ctx, v)
	if e != nil || o.State != protocol.InstanceStopped {
		return errors.Join(e, errors.New("fleet paused instance lost across worker reopen"))
	}
	if e = l.fleetAction("detach", "detach", v, protocol.InstanceDetached, protocol.InstanceStopped); e != nil {
		return e
	}
	if e = l.fleetAction("adopt", "adopt", v, protocol.InstanceStopped, protocol.InstanceStopped); e != nil {
		return e
	}
	if e = l.fleetAction("start", "start", v, protocol.InstanceActive, protocol.InstanceActive); e != nil {
		return e
	}
	if e = l.fleetAction("restart", "restart", v, protocol.InstanceActive, protocol.InstanceActive); e != nil {
		return e
	}
	if e = l.fleetExecute("restore", "ensure", l.fleetRoute(1, false)); e != nil {
		return e
	}
	return l.fleetFIB(1, false)
}

// Keep a real TCP connection and independent UDP socket open on each
// unaffected spoke throughout the selected sibling lifecycle. No dial
// retry or reconnect can hide interruption of the established session.
func (l lab) fleetStream(receiver bool, n int) error {
	peer := string(rune('a' + n))
	if l.side != "a" {
		peer = "a"
	}
	local, remote := l.fleetLogical(l.side), l.fleetLogical(peer)
	port := 39080 + 2*n
	const end = uint32(0xffffffff)
	const size = 64
	frame := func(seq uint32) []byte {
		b := make([]byte, size)
		binary.BigEndian.PutUint32(b, seq)
		copy(b[4:], fmt.Sprintf("nodrix-private-fleet-peer-%d", n))
		return b
	}
	response := func(b []byte) []byte {
		out := append([]byte(nil), b...)
		for i := range out {
			out[i] ^= 0xa5
		}
		return out
	}
	check := func(got, want []byte) error {
		if !bytes.Equal(got, want) {
			return errors.New("fleet stream payload differs")
		}
		return nil
	}
	roundDeadline := func() time.Time { return time.Now().Add(3 * time.Second) }
	if receiver {
		tcp, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(local), Port: port})
		if e != nil {
			return e
		}
		defer tcp.Close()
		udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(local), Port: port + 1})
		if e != nil {
			return e
		}
		defer udp.Close()
		if e = os.WriteFile(l.path(fmt.Sprintf("stream-listen-%d", n)), []byte("ready"), 0600); e != nil {
			return e
		}
		tcp.SetDeadline(time.Now().Add(20 * time.Second))
		c, e := tcp.AcceptTCP()
		if e != nil {
			return e
		}
		defer c.Close()
		if c.RemoteAddr().(*net.TCPAddr).IP.String() != remote {
			return errors.New("fleet stream TCP source differs")
		}
		for seq := uint32(0); l.ctx.Err() == nil; seq++ {
			c.SetDeadline(roundDeadline())
			udp.SetDeadline(roundDeadline())
			got := make([]byte, size)
			if _, e = io.ReadFull(c, got); e != nil {
				return e
			}
			received := binary.BigEndian.Uint32(got)
			if received == end {
				if seq < 2 {
					return errors.New("fleet stream had fewer than two verified exchanges")
				}
				if e = check(got, frame(end)); e != nil {
					return e
				}
				if _, e = c.Write(response(got)); e != nil {
					return e
				}
				fmt.Printf("FLEET_HELD_SESSION_PASS role=receiver peer=%d frames=%d\n", n, seq)
				return nil
			}
			if e = check(got, frame(seq)); e != nil {
				return e
			}
			if _, e = c.Write(response(got)); e != nil {
				return e
			}
			buf := make([]byte, size+1)
			length, addr, e := udp.ReadFromUDP(buf)
			if e != nil {
				return e
			}
			if addr.IP.String() != remote {
				return errors.New("fleet stream UDP source differs")
			}
			if e = check(buf[:length], got); e != nil {
				return e
			}
			if _, e = udp.WriteToUDP(response(got), addr); e != nil {
				return e
			}
		}
		return l.ctx.Err()
	}
	d := net.Dialer{Timeout: 10 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	c, e := d.DialContext(l.ctx, "tcp4", net.JoinHostPort(remote, strconv.Itoa(port)))
	if e != nil {
		return e
	}
	defer c.Close()
	d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(local)}
	u, e := d.DialContext(l.ctx, "udp4", net.JoinHostPort(remote, strconv.Itoa(port+1)))
	if e != nil {
		return e
	}
	defer u.Close()
	tcpRound := func(b []byte) error {
		c.SetDeadline(roundDeadline())
		if _, e := c.Write(b); e != nil {
			return e
		}
		got := make([]byte, size)
		if _, e := io.ReadFull(c, got); e != nil {
			return e
		}
		return check(got, response(b))
	}
	for seq := uint32(0); l.ctx.Err() == nil; seq++ {
		if seq >= 2 {
			if _, e = os.Stat(l.path("stream-finish")); e == nil {
				if e = tcpRound(frame(end)); e != nil {
					return e
				}
				fmt.Printf("FLEET_HELD_SESSION_PASS role=sender peer=%d frames=%d\n", n, seq)
				return nil
			} else if !errors.Is(e, os.ErrNotExist) {
				return e
			}
		}
		b := frame(seq)
		if e = tcpRound(b); e != nil {
			return e
		}
		u.SetDeadline(roundDeadline())
		if _, e = u.Write(b); e != nil {
			return e
		}
		got := make([]byte, size+1)
		length, e := u.Read(got)
		if e != nil {
			return e
		}
		if e = check(got[:length], response(b)); e != nil {
			return e
		}
		if seq == 0 {
			if e = os.WriteFile(l.path(fmt.Sprintf("stream-active-%d", n)), []byte("verified"), 0600); e != nil {
				return e
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return l.ctx.Err()
}

func (l lab) fleetCleanup() error {
	for _, n := range l.fleetPeers() {
		for _, alt := range []bool{false, true} {
			if alt && n != 1 {
				continue
			}
			for _, v := range []protocol.Resource{l.fleetRoute(n, alt), l.fleetLink(n, alt)} {
				if v.Link != nil && n == 1 && !alt {
					// The selected route was explicitly removed above.
					// Qualify deletion of the durable stopped configuration
					// after native resume/restart and payload verification.
					if e := l.fleetAction("cleanup-stop", "stop", v, protocol.InstanceStopped, protocol.InstanceStopped); e != nil {
						return e
					}
				}
				if e := l.fleetExecute("cleanup", "remove", v); e != nil {
					return e
				}
				if v.Link != nil {
					o, e := l.stl.ObserveInstance(l.ctx, v)
					if e != nil || o.State != protocol.InstanceAbsent || o.Owned {
						return errors.Join(e, fmt.Errorf("fleet native absence not verified: %s %+v", v.Key(), o))
					}
					if v.Link.Backend == protocol.STLModeGREFou {
						raw, e := exec.CommandContext(l.ctx, "/usr/sbin/ip", "-json", "fou", "show").Output()
						var rows []struct {
							Port uint16 `json:"port"`
						}
						if e != nil || json.Unmarshal(raw, &rows) != nil || rows == nil {
							return errors.Join(e, errors.New("FOU removal inventory unavailable"))
						}
						for _, row := range rows {
							if row.Port == v.Link.UDPPort {
								return errors.New("selected FOU receive mapping retained after stopped removal")
							}
						}
					}
					if n == 1 && !alt {
						fmt.Printf("FLEET_STOPPED_REMOVAL_PASS side=%s mode=%s\n", l.side, v.Link.Backend)
					}
				}
				status, e := l.j.Status(l.ctx, v.Key())
				if e != nil || status["managed"] != false || status["pending"] != "" {
					return errors.Join(e, errors.New("fleet retirement not terminal"))
				}
			}
		}
	}
	if e := l.fleetExecute("cleanup", "remove", l.fleetAddress()); e != nil {
		return e
	}
	fmt.Printf("FLEET_CLEANUP_PASS side=%s\n", l.side)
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
	fleet := strings.HasPrefix(*phase, "fleet-")
	fleetPrimary := os.Getenv("NODRIX_TEST_FLEET_PRIMARY")
	if fleetPrimary == "" {
		fleetPrimary = "gre"
	}
	if fleet && fleetPrimary != "gre" && fleetPrimary != "ipip" && fleetPrimary != protocol.STLModeGREFou {
		return errors.New("select an implemented R1 plain mode for this fixture")
	}
	validSide := *side == "a" || *side == "b" || fleet && len(*side) == 1 && (*side)[0] >= 'c' && (*side)[0] <= 'f'
	if os.Geteuid() != 0 || !validSide || !protocol.ValidDigest(*digest) {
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
	timeout := 90 * time.Second
	if fleet {
		timeout = 4 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	s := engine.STL{Binary: "/usr/local/bin/stl", IP: "/usr/sbin/ip", Digest: *digest}
	l := lab{ctx: ctx, side: *side, fleetPrimary: fleetPrimary, stl: s}
	if fleet && (*phase == "fleet-stream-receive" || *phase == "fleet-stream-send") {
		n, e := strconv.Atoi(*which)
		if e != nil || n < 2 || n > 5 || l.side != "a" && int(l.side[0]-'a') != n {
			return errors.New("select exact unaffected fixture spoke")
		}
		return l.fleetStream(*phase == "fleet-stream-receive", n)
	}
	if fleet && (*phase == "fleet-fib" || *phase == "fleet-receive" || *phase == "fleet-send") {
		n, e := strconv.Atoi(*which)
		if e != nil || n < 1 || n > 5 || l.side != "a" && int(l.side[0]-'a') != n {
			return errors.New("select exact fixture spoke")
		}
		if *phase == "fleet-fib" {
			return l.fleetFIB(n, n == 1 && strings.HasPrefix(*label, "stopped"))
		}
		peer := string(rune('a' + n))
		if l.side != "a" {
			peer = "a"
		}
		return l.trafficBetween(*phase == "fleet-receive", *label, l.fleetLogical(l.side), l.fleetLogical(peer), 38080+2*n, "FLEET")
	}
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
	case "fleet-create":
		return l.fleetCreate()
	case "fleet-stop":
		return l.fleetLifecycle(false)
	case "fleet-resume":
		return l.fleetLifecycle(true)
	case "fleet-cleanup":
		return l.fleetCleanup()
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
