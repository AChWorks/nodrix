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
func wireGuardLocalError(detail string) error {
	return diagnostic.Known("wireguard.local.arguments", "validation", errors.New(detail))
}

func readWireGuardSelection(path string, out any) error {
	if !filepath.IsAbs(path) {
		return wireGuardLocalError("select an absolute local JSON file")
	}
	if err := config(path, out); err != nil {
		return diagnostic.Wrap("wireguard.local.selection", err)
	}
	return nil
}

func runWireGuardLocal(ctx context.Context, args []string, out, stderr io.Writer) error {
	f := flag.NewFlagSet("wireguard-local", flag.ContinueOnError)
	f.SetOutput(stderr)
	cfg := f.String("config", "", "absolute selected Agent configuration")
	action := f.String("action", "", "create, preview, import, resume, observe, takeover, adopt, release")
	handoff := f.String("handoff", "", "absolute protected native handoff (never a central payload)")
	request := f.String("request", "", "absolute local public creator request")
	review := f.String("review", "", "absolute retained local preview JSON")
	link := f.String("link", "", "exact native Link ID for observe")
	resource := f.String("resource", "", "absolute retained public resource JSON for an existing local operation")
	operation := f.String("operation", "", "exact local operation ID")
	fence := f.Int64("fence", -1, "explicit current resource fence for local operation")
	timeout := f.Duration("timeout", 0, "optional caller-selected overall request budget")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return wireGuardLocalError("invalid options; see wireguard-local -help")
	}
	if f.NArg() != 0 || !filepath.IsAbs(*cfg) || *timeout < 0 {
		return wireGuardLocalError("select one absolute Agent configuration and valid options")
	}
	used := map[string]bool{"config": true, "action": true, "timeout": true}
	require := func(names ...string) bool {
		for _, name := range names {
			used[name] = true
			switch name {
			case "handoff", "request", "review", "resource":
				if !filepath.IsAbs(f.Lookup(name).Value.String()) {
					return false
				}
			case "link":
				if !protocol.ValidSTLLinkID(*link) {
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
	var selected bool
	switch *action {
	case "create":
		selected = require("request", "handoff")
	case "preview":
		selected = require("handoff")
	case "import", "resume":
		selected = require("handoff", "review")
	case "observe":
		selected = require("link")
	case "takeover", "adopt", "release":
		selected = require("resource", "operation", "fence")
	default:
		return wireGuardLocalError("select a supported protected local WireGuard action")
	}
	f.Visit(func(v *flag.Flag) {
		if !used[v.Name] {
			selected = false
		}
	})
	if !selected {
		return wireGuardLocalError("select exact inputs for the chosen action; unrelated options are not used")
	}
	var c agentConfig
	if err := readWireGuardSelection(*cfg, &c); err != nil {
		return err
	}
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}
	if *action == "takeover" || *action == "adopt" || *action == "release" {
		var v protocol.Resource
		if err := readWireGuardSelection(*resource, &v); err != nil {
			return err
		}
		return wireGuardLocalOperation(ctx, c, *action, *operation, *fence, v, out)
	}
	if c.STL == nil {
		return wireGuardLocalError("selected Agent has no configured STL provider")
	}
	s := *c.STL
	var value any
	var err error
	switch *action {
	case "create":
		var v engine.WireGuardCreate
		if err = readWireGuardSelection(*request, &v); err != nil {
			return err
		}
		value, err = s.CreateWireGuard(ctx, v, *handoff)
	case "preview":
		value, err = s.PreviewWireGuard(ctx, *handoff)
	case "import", "resume":
		var p engine.WireGuardPreview
		if err = readWireGuardSelection(*review, &p); err != nil {
			return err
		}
		if *action == "import" {
			value, err = s.ImportWireGuard(ctx, *handoff, p)
		} else {
			value, err = s.ResumeWireGuard(ctx, *handoff, p)
		}
	case "observe":
		value, err = s.ReadWireGuardResource(ctx, *link)
	}
	if err != nil {
		return diagnostic.Wrap("wireguard.local."+*action, err)
	}
	return diagnostic.Wrap("wireguard.local.output", json.NewEncoder(out).Encode(value))
}

// Use the existing authenticated Unix socket, local peer UID policy,
// journal, claim/fence and receipt contracts. Retain the exact public
// resource input for replay, rather than rediscovering a changed resource
// and reusing an operation ID with a different fingerprint. No implicit
// takeover, release, adoption or offline journal writer is introduced.
func wireGuardLocalOperation(ctx context.Context, c agentConfig, action, id string, fence int64, v protocol.Resource, out io.Writer) error {
	if v.Engine != "stl" || v.Link == nil || v.Link.Backend != protocol.STLModeWireGuard || v.Link.WireGuard == nil {
		return wireGuardLocalError("select an exact public native WireGuard resource")
	}
	if action != "takeover" && action != "adopt" && action != "release" {
		return wireGuardLocalError("select one existing local ownership action")
	}
	command := protocol.Command{Version: protocol.Version, Node: c.Node, Epoch: c.Epoch, Actor: "local-uid:" + strconv.Itoa(os.Geteuid()), ID: id, Fence: fence, Action: action, Resource: v}
	if err := command.Validate(); err != nil {
		return diagnostic.Wrap("wireguard.local.operation", err)
	}
	if !filepath.IsAbs(c.Socket) {
		return wireGuardLocalError("select the configured Agent owner socket")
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
		return diagnostic.Known("wireguard.local.receipt", "unknown", errors.New("operation outcome unconfirmed; reconcile exact operation and selected Agent identity"))
	}
	if err = json.NewEncoder(out).Encode(receipt); err != nil {
		return diagnostic.Wrap("wireguard.local.receipt_output", err)
	}
	if receipt.State != "verified" {
		return diagnostic.Known("wireguard.local.receipt", receipt.State, errors.New("selected local ownership operation not verified; inspect retained receipt"))
	}
	if action == "adopt" && receipt.Observed != "present" {
		return diagnostic.Known("wireguard.local.receipt", "unknown", errors.New("verified adoption lacks present readback; inspect retained receipt"))
	}
	return nil
}
