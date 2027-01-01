package protocol

import (
	"slices"
	"testing"
)

func TestSTLPathReceiptCapability(t *testing.T) {
	c := Command{Version: Version, Action: PathDirectAction, Path: &PathTask{}}
	r := Receipt{PathResult: &PathAttempt{Native: &PathNativeContext{Executor: PathSTLExecutor}}}
	old := PollRequest{PathWorkload: true, PathService: true}
	if c.ReceiptSupported(old, r, false) {
		t.Fatal("old peer admitted the native STL report format")
	}
	current := PollRequest{PathWorkload: true}
	if !c.ReceiptSupported(current, r, true) {
		t.Fatal("compatible report consumer deferred the receipt")
	}
	r.PathResult.Native.Executor = "iperf3"
	if !c.ReceiptSupported(old, r, false) {
		t.Fatal("generic receipt unnecessarily deferred")
	}
	c.Action = PathServiceAction
	if !c.ReceiptSupported(old, r, false) || c.ReceiptSupported(current, r, true) {
		t.Fatal("service receipt capability changed")
	}
}

func TestCommandDispatchAndReceiptParity(t *testing.T) {
	session := JoinResult{Version: Version, Node: "node", Epoch: "epoch", LinkDiagnosis: true, NativeRepair: true, ProbeControl: true,
		RouteTransition: true, RouteRecovery: true, RouteCancellation: true, TypedRouteAttachment: true,
		PathWorkload: true, PathService: true, ResourceFeatures: append(ResourceFeatures(), "unknown")}
	all := session.CommandPoll()
	if len(all.QueueLookahead()) != 0 || !slices.Equal(all.ResourceFeatures, ResourceFeatures()) {
		t.Fatal("unexpected negotiated capabilities", all)
	}
	session.PathWorkload, session.RouteCancellation = false, false
	if peer := session.CommandPoll(); peer.PathService || peer.RouteRecovery {
		t.Fatal("dependent capability advertised without its prerequisite")
	}
	fou := Resource{Engine: "stl", Link: &Link{Backend: STLModeGREFou}}
	guard := Resource{Engine: "route", Route: &RouteBinding{AttachmentRef: &AttachmentRef{Engine: "stl"}}}
	for _, tc := range []struct {
		name string
		c    Command
		peer PollRequest
		want DispatchDecision
	}{
		{"measure", Command{Action: "measure", Resource: Resource{Engine: "stl"}}, PollRequest{}, DispatchSkipAction},
		{"unknown codec before action", Command{Action: "measure", Resource: fou}, PollRequest{}, DispatchBlocked},
		{"known codec without action", Command{Action: "measure", Resource: fou}, PollRequest{ResourceFeatures: []string{ResourceFeatureGREFou}}, DispatchSkipAction},
		{"repair", Command{Action: "repair", Resource: fou}, PollRequest{ResourceFeatures: ResourceFeatures()}, DispatchSkipAction},
		{"probe", Command{Action: "measure", Resource: Resource{Engine: "probe"}}, PollRequest{LinkDiagnosis: true}, DispatchBlocked},
		{"probe without diagnosis", Command{Action: "measure", Resource: Resource{Engine: "probe"}}, PollRequest{ProbeControl: true}, DispatchReady},
		{"service", Command{Action: PathServiceAction}, PollRequest{PathWorkload: true}, DispatchBlocked},
		{"recovery", Command{Action: RoutePrepareAction, RouteTransition: &RouteTransition{RecoverySHA256: "digest"}}, PollRequest{RouteTransition: true, RouteCancellation: true}, DispatchSkipAction},
		{"guard", Command{Action: RouteSwitchAction, RouteTransition: &RouteTransition{Guard: guard}}, PollRequest{RouteTransition: true}, DispatchBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.c
			c.Version = c.WireVersion()
			if got := c.Dispatch(tc.peer, false); got != tc.want || c.ReceiptSupported(tc.peer, Receipt{}, false) != (got == DispatchReady) {
				t.Fatal("dispatch or receipt capability mismatch", got)
			}
			if tc.want == DispatchSkipAction && !slices.Contains(tc.peer.QueueLookahead(), c.Action) {
				t.Fatal("skippable action omitted from candidate query")
			}
			if c.Dispatch(all, false) != DispatchReady || !c.ReceiptSupported(all, Receipt{}, true) {
				t.Fatal("fully capable peer deferred")
			}
		})
	}
	switchCmd := Command{Version: Version, Action: RouteSwitchAction, RouteTransition: &RouteTransition{}}
	all.RouteCancellation = false
	if switchCmd.Dispatch(all, true) != DispatchBlocked || switchCmd.Dispatch(all, false) != DispatchReady {
		t.Fatal("cancellation must block the exact switch only")
	}
	switchCmd.RouteTransition = nil
	if switchCmd.Dispatch(all, false) != DispatchBlocked {
		t.Fatal("missing transition")
	}
}

func TestCommandReplacementRollbackCapabilities(t *testing.T) {
	from := Resource{Engine: "frp", Instance: "server", FRP: &FRP{Credential: "token", Server: &FRPServer{Control: "127.0.0.1:7000"}}}
	to := Resource{Engine: "frp", Instance: "server", FRP: &FRP{Credential: "token", Server: &FRPServer{Control: "127.0.0.1:7000", Registration: &FRPRegistrationConfig{Bind: "127.0.0.1:7500", Credential: "observer"}, Options: FRPServerOptions{TCPMux: new(false)}}}}
	c := Command{ID: "rollback", Node: "node", Epoch: "epoch", Actor: "operator", Action: "reconcile", Resource: from,
		ConfigurationRecovery: &NativeConfigurationRecovery{Target: to, CertificateRecovery: CertificateRecovery{
			OperationID: "previous", Fingerprint: Digest([]byte("snapshot")), Source: "remote", Direction: "rollback"}}}
	c.Version = c.WireVersion()
	if err := c.Validate(); err != nil || c.Version != CommandFRPOptionsVersion {
		t.Fatal("invalid rollback fixture", err)
	}
	r := NewReceipt(c, "rejected", "fixture")
	before := c.Fingerprint()
	for _, f := range []string{ResourceFeatureFRP, ResourceFeatureFRPRegistration, ResourceFeatureFRPOptions, ResourceFeatureNativeConfiguration} {
		p := PollRequest{ResourceFeatures: slices.DeleteFunc(ResourceFeatures(), func(v string) bool { return v == f })}
		if c.Dispatch(p, false) != DispatchBlocked || c.ReceiptSupported(p, r, false) {
			t.Fatal("rollback missing required capability", f)
		}
	}
	full := PollRequest{ResourceFeatures: ResourceFeatures()}
	if c.Dispatch(full, false) != DispatchReady || !c.ReceiptSupported(full, r, false) || !r.Match(c) || before != c.Fingerprint() {
		t.Fatal("exact rollback changed or refused")
	}
	c.Version = Version
	if c.Dispatch(full, false) != DispatchBlocked || c.ReceiptSupported(full, r, false) {
		t.Fatal("downgraded wire shape accepted")
	}
}

func TestEnsureOptionalReceiptCapabilities(t *testing.T) {
	c := Command{Version: Version, Action: "ensure"}
	for feature, r := range map[string]Receipt{
		ResourceFeatureCreationCleanup:  {CreationNativeIdentity: "proof"},
		ResourceFeatureEnsureContinuity: {EnsureContinuity: EnsureContinuityUnqualified},
	} {
		p := PollRequest{}
		if c.Dispatch(p, false) != DispatchReady || !c.ReceiptSupported(p, Receipt{}, false) || c.ReceiptSupported(p, r, false) {
			t.Fatal("optional evidence changed ordinary admission or was stripped", feature)
		}
		p.ResourceFeatures = []string{feature}
		if !c.ReceiptSupported(p, r, false) {
			t.Fatal("supported proof deferred", feature)
		}
	}
}
