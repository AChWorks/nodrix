package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The local operator and the selected native provider retain the original
// protected handoff. Only public resource projections enter the existing
// Agent operation channel; pairing itself is not an adoption or a grant.
func protectedSTLLocalError(mode, detail string) error {
	return diagnostic.Known(mode+".local.arguments", "validation", errors.New(detail))
}

func readProtectedSTLSelection(mode, path string, out any) error {
	if !filepath.IsAbs(path) {
		return protectedSTLLocalError(mode, "select an absolute local JSON file")
	}
	if err := config(path, out); err != nil {
		return diagnostic.Wrap(mode+".local.selection", err)
	}
	return nil
}

func runWireGuardLocal(ctx context.Context, args []string, out, stderr io.Writer) error {
	return runProtectedSTLLocal(ctx, "wireguard", args, out, stderr)
}

func runIPsecLocal(ctx context.Context, args []string, out, stderr io.Writer) error {
	return runProtectedSTLLocal(ctx, "ipsec", args, out, stderr)
}

func runCarrierLocal(ctx context.Context, args []string, out, stderr io.Writer) error {
	return runProtectedSTLLocal(ctx, "carrier", args, out, stderr)
}

func runProtectedSTLLocal(ctx context.Context, mode string, args []string, out, stderr io.Writer) error {
	f := flag.NewFlagSet(mode+"-local", flag.ContinueOnError)
	f.SetOutput(stderr)
	cfg := f.String("config", "", "absolute selected Agent configuration")
	actions := "create, preview, import, recover-handoff, intent, observe, status, connect, activate-staged, reconcile, reconcile-xfrm, retire, takeover, adopt, release"
	var carrier string
	var local engine.STLCarrierLocalOptions
	if mode == "wireguard" {
		actions = "create, preview, import, resume, recover-handoff, intent, observe, retire, takeover, adopt, release"
	}
	if mode == "carrier" {
		actions = "create, preview, import, resume, observe, status, resource, takeover, adopt, release, retire; WSS: replacement-plan, supersede, reconcile-original/vacant/repair-vacant/removed/cold-boot, arm-cold-boot; QUIC: reconcile-original/cold-boot; MASQUE: reconcile; Spoof: observe/status/resource/takeover/adopt/release/retire"
		f.StringVar(&carrier, "mode", "", "native carrier: wss, quic, masque, spoof")
		f.StringVar(&local.CertificateFile, "certificate-file", "", "MASQUE local listener certificate path")
		f.StringVar(&local.PrivateKeyFile, "private-key-file", "", "MASQUE local listener private key path")
		f.StringVar(&local.WebOrigin, "web-origin", "", "MASQUE local web origin")
	}
	var crashSource, publicKey, replacement string
	if mode == "wireguard" || mode == "ipsec" {
		f.StringVar(&crashSource, "source", "", "absolute original native Quick Link crash temporary")
	}
	if mode == "wireguard" {
		f.StringVar(&publicKey, "public-key", "", "original local WireGuard PUBLIC key for explicit retirement")
	}
	if mode == "carrier" {
		f.StringVar(&replacement, "replacement", "", "exact replacement WSS Link ID")
	}
	action := f.String("action", "", actions)
	handoff := f.String("handoff", "", "absolute protected native handoff (never a central payload)")
	request := f.String("request", "", "absolute local public creator request")
	review := f.String("review", "", "absolute retained local preview or public intent review JSON")
	linkHelp := "exact native Link ID for observe/intent/recovery"
	if mode == "carrier" {
		linkHelp = "exact native Link ID for observe/status/resource/recovery"
	}
	link := f.String("link", "", linkHelp)
	resource := f.String("resource", "", "absolute retained public resource JSON for the selected local operation")
	operation := f.String("operation", "", "exact local operation ID")
	fence := f.Int64("fence", -1, "explicit current resource fence for local operation")
	timeout := f.Duration("timeout", 0, "optional caller-selected overall request budget")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return protectedSTLLocalError(mode, "invalid options; see "+mode+"-local -help")
	}
	if f.NArg() != 0 || !filepath.IsAbs(*cfg) || *timeout < 0 {
		return protectedSTLLocalError(mode, "select one absolute Agent configuration and valid options")
	}
	used := map[string]bool{"config": true, "action": true, "timeout": true}
	if mode == "carrier" {
		used["mode"] = true
		if carrier != "wss" && carrier != "quic" && carrier != "masque" && carrier != "spoof" {
			return protectedSTLLocalError(mode, "select a native carrier: wss, quic, masque, spoof")
		}
		if carrier == protocol.STLModeSpoof {
			switch *action {
			case "observe", "status", "resource", "adopt", "takeover", "release", "retire":
			default:
				return protectedSTLLocalError(mode, "Spoof uses its distinct protected Setup Code workflow")
			}
		}
		if carrier == "masque" && (*action == "create" || *action == "import") {
			used["certificate-file"], used["private-key-file"], used["web-origin"] = true, true, true
		}
	}
	require := func(names ...string) bool {
		for _, name := range names {
			used[name] = true
			switch name {
			case "handoff", "request", "review", "resource", "source":
				if !filepath.IsAbs(f.Lookup(name).Value.String()) {
					return false
				}
			case "link", "replacement":
				if !protocol.ValidSTLLinkID(f.Lookup(name).Value.String()) {
					return false
				}
			case "public-key":
				if !protocol.ValidWireGuardPublicKey(publicKey) {
					return false
				}
			case "operation":
				if !protocol.ValidID(*operation) {
					return false
				}
			case "fence":
				if *fence < 0 {
					return false
				}
			}
		}
		return true
	}
	nativeMode := mode
	if mode == "carrier" {
		nativeMode = carrier
	}
	continuation := engine.STLProtectedContinuationSupported(nativeMode, *action)
	var selected bool
	switch *action {
	case "create":
		selected = require("request", "handoff")
	case "preview":
		selected = require("handoff")
	case "import":
		selected = require("handoff", "review")
	case "resume":
		selected = (mode == "wireguard" || mode == "carrier") && require("handoff", "review")
	case "recover-handoff":
		selected = mode != "carrier" && require("source", "handoff", "link")
	case "replacement-plan":
		selected = mode == "carrier" && carrier == "wss" && require("link")
	case "supersede":
		selected = mode == "carrier" && carrier == "wss" && require("link", "replacement", "review")
	case "retire":
		if mode == "wireguard" {
			selected = require("link", "public-key")
		} else {
			selected = continuation && require("link", "review")
		}
	case "observe":
		selected = require("link")
	case "intent":
		selected = mode != "carrier" && require("link")
	case "resource":
		selected = mode == "carrier" && require("link")
	case "status":
		if mode == "carrier" {
			selected = require("link")
		} else {
			selected = mode == "ipsec" && require("resource")
		}
	case "connect":
		selected = mode == "ipsec" && require("resource")
	case "takeover", "adopt", "release":
		selected = require("resource", "operation", "fence")
	default:
		if !continuation {
			return protectedSTLLocalError(mode, "select a supported protected local "+mode+" action")
		}
		selected = require("link", "review")
	}
	f.Visit(func(v *flag.Flag) {
		if !used[v.Name] {
			selected = false
		}
	})
	if !selected {
		return protectedSTLLocalError(mode, "select exact inputs for the chosen action; unrelated options are not used")
	}
	var c agentConfig
	if err := readProtectedSTLSelection(mode, *cfg, &c); err != nil {
		return err
	}
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}
	if *action == "takeover" || *action == "adopt" || *action == "release" {
		var v protocol.Resource
		if err := readProtectedSTLSelection(mode, *resource, &v); err != nil {
			return err
		}
		operationMode := mode
		if mode == "carrier" {
			operationMode = engine.STLCarrierBackend(carrier)
		}
		return protectedSTLLocalOperation(ctx, operationMode, c, *action, *operation, *fence, v, out)
	}
	s, found, err := protectedLocalSTLProvider(ctx, *cfg, c)
	if err != nil {
		return diagnostic.Wrap(mode+".local.provider", err)
	}
	if !found {
		return protectedSTLLocalError(mode, "selected Agent has no configured STL provider")
	}
	var value any
	if *action == "recover-handoff" {
		value, err = s.RecoverHandoff(ctx, *link, crashSource, *handoff)
	} else if mode == "wireguard" && *action == "retire" {
		value, err = s.RetireWireGuardCredential(ctx, *link, publicKey)
	} else if mode == "carrier" && *action == "replacement-plan" {
		value, err = s.PlanWSSReplacement(ctx, *link)
	} else if mode == "carrier" && *action == "supersede" {
		var p engine.STLWSSReplacementPlan
		if err = readProtectedSTLSelection(mode, *review, &p); err != nil {
			return err
		}
		value, err = s.SupersedeWSS(ctx, *link, replacement, p)
	} else if continuation {
		var v engine.STLProtectedIntent
		if err = readProtectedSTLSelection(mode, *review, &v); err != nil {
			return err
		}
		value, err = s.ContinueProtected(ctx, nativeMode, *action, *link, v)
	} else if mode == "carrier" {
		switch *action {
		case "create":
			// This is the provider's native public creator JSON, not a
			// second NODRIX schema. Open the selected regular file once.
			f, e := openConfig(*request)
			if e != nil {
				return diagnostic.Wrap(mode+".local.selection", e)
			}
			defer f.Close()
			value, err = s.CreateCarrier(ctx, carrier, f, *handoff, local)
		case "preview":
			value, err = s.PreviewCarrier(ctx, carrier, *handoff)
		case "import", "resume":
			var p engine.STLCarrierPreview
			if err = readProtectedSTLSelection(mode, *review, &p); err != nil {
				return err
			}
			value, err = s.ApplyCarrierHandoff(ctx, carrier, *action, *handoff, p, local)
		case "observe":
			value, err = s.ReadCarrierIntent(ctx, carrier, *link)
		case "status":
			value, err = s.ObserveCarrier(ctx, carrier, *link)
		case "resource":
			value, err = s.ReadCarrierResource(ctx, carrier, *link)
		}
	} else if mode == "ipsec" {
		switch *action {
		case "create":
			var v engine.IPsecCreate
			if err = readProtectedSTLSelection(mode, *request, &v); err != nil {
				return err
			}
			value, err = s.CreateIPsec(ctx, v, *handoff)
		case "preview":
			value, err = s.PreviewIPsec(ctx, *handoff)
		case "import":
			var p engine.IPsecPreview
			if err = readProtectedSTLSelection(mode, *review, &p); err != nil {
				return err
			}
			value, err = s.ImportIPsec(ctx, *handoff, p)
		case "intent":
			value, err = s.ReadProtectedIntent(ctx, "ipsec", *link)
		case "observe":
			value, err = s.ReadIPsecResource(ctx, *link)
		case "status", "connect":
			var v protocol.Resource
			if err = readProtectedSTLSelection(mode, *resource, &v); err != nil {
				return err
			}
			if *action == "status" {
				value, err = s.ObserveIPsec(ctx, v)
			} else {
				value, err = s.ConnectIPsec(ctx, v)
			}
		}
	} else {
		switch *action {
		case "create":
			var v engine.WireGuardCreate
			if err = readProtectedSTLSelection(mode, *request, &v); err != nil {
				return err
			}
			value, err = s.CreateWireGuard(ctx, v, *handoff)
		case "preview":
			value, err = s.PreviewWireGuard(ctx, *handoff)
		case "import", "resume":
			var p engine.WireGuardPreview
			if err = readProtectedSTLSelection(mode, *review, &p); err != nil {
				return err
			}
			if *action == "import" {
				value, err = s.ImportWireGuard(ctx, *handoff, p)
			} else {
				value, err = s.ResumeWireGuard(ctx, *handoff, p)
			}
		case "intent":
			value, err = s.ReadProtectedIntent(ctx, "wireguard", *link)
		case "observe":
			value, err = s.ReadWireGuardResource(ctx, *link)
		}
	}
	if err != nil {
		return diagnostic.Wrap(mode+".local."+*action, err)
	}
	return diagnostic.Wrap(mode+".local.output", json.NewEncoder(out).Encode(value))
}

// A protected local operation must see the provider selected by the Agent,
// including an on-demand installation whose exact artifact selection is
// retained separately from enrollment configuration. Resolve only the
// existing selection; never provision, migrate, or open the live Journal
// from this command. Explicit STL configuration retains its prior priority.
func protectedLocalSTLProvider(ctx context.Context, path string, c agentConfig) (engine.STL, bool, error) {
	if c.STL != nil {
		return *c.STL, true, nil
	}
	if !c.ManagedEngineProvisioning {
		return engine.STL{}, false, nil
	}
	_, registry, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil {
		return engine.STL{}, false, err
	}
	s, ok := registry["stl"].(engine.STL)
	return s, ok, nil
}

// Use the existing authenticated Unix socket, local peer UID policy,
// journal, claim/fence and receipt contracts. Retain the exact public
// resource input for replay, rather than rediscovering a changed resource
// and reusing an operation ID with a different fingerprint. No implicit
// takeover, release, adoption or offline journal writer is introduced.
func protectedSTLLocalOperation(ctx context.Context, mode string, c agentConfig, action, id string, fence int64, v protocol.Resource, out io.Writer) error {
	matches := v.Engine == "stl" && v.Link != nil &&
		(mode == "wireguard" && v.Link.Backend == protocol.STLModeWireGuard && v.Link.WireGuard != nil ||
			mode == "ipsec" && v.Link.IsIPsec() || v.Link.IsCarrier() && v.Link.Backend == mode)
	if !matches {
		return protectedSTLLocalError(mode, "select an exact public native "+mode+" resource")
	}
	if action != "takeover" && action != "adopt" && action != "release" {
		return protectedSTLLocalError(mode, "select one existing local ownership action")
	}
	command := protocol.Command{Node: c.Node, Epoch: c.Epoch, Actor: "local-uid:" + strconv.Itoa(os.Geteuid()), ID: id, Fence: fence, Action: action, Resource: v}
	command.Version = command.WireVersion()
	if err := command.Validate(); err != nil {
		return diagnostic.Wrap(mode+".local.operation", err)
	}
	if !filepath.IsAbs(c.Socket) {
		return protectedSTLLocalError(mode, "select the configured Agent owner socket")
	}
	raw, err := json.Marshal(command)
	if err != nil {
		return err
	}
	var response bytes.Buffer
	err = runOpsRequest(ctx, c.Socket, "local-operation", http.MethodPost, "/v1/operations/selected", bytes.NewReader(raw), &response)
	if err != nil {
		// The generic operations client owns safe HTTP diagnostics and
		// uncertain transport outcomes; never reinterpret them as a receipt.
		_, writeErr := io.Copy(out, &response)
		return errors.Join(err, writeErr)
	}
	var receipt protocol.Receipt
	if err = decodeConfig(&response, &receipt); err != nil || receipt.ValidateFor(command, "local") != nil {
		return diagnostic.Known(mode+".local.receipt", "unknown", errors.New("operation outcome unconfirmed; reconcile exact operation and selected Agent identity"))
	}
	if err = json.NewEncoder(out).Encode(receipt); err != nil {
		return diagnostic.Wrap(mode+".local.receipt_output", err)
	}
	if receipt.State != "verified" {
		return diagnostic.Known(mode+".local.receipt", receipt.State, errors.New("selected local ownership operation not verified; inspect retained receipt"))
	}
	if action == "adopt" && receipt.Observed != "present" {
		return diagnostic.Known(mode+".local.receipt", "unknown", errors.New("verified adoption lacks present readback; inspect retained receipt"))
	}
	return nil
}
