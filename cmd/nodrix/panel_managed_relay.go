package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type panelRelay struct {
	Statuses           []controller.ManagedRelayStatus
	Target, Enrollment string
	Review             *relaySelection
	Raw, Signature     string
}

type relaySelection struct {
	Node, ID, Operation, Action, Expected string
	Relay                                 protocol.ManagedRelay
	Pending                               []string
}

type relayChoice struct {
	Key, Node, Method, Management, Enrollment, Target string
}

func relayConflict() error {
	return diagnostic.Known("management_paths.relay", "conflict", errors.New("The selected relay or its dependencies changed or are unavailable. Refresh and review the current endpoints."))
}

func (p *panel) relayEnrollment() string {
	if !p.secure {
		return ""
	}
	u, err := p.cfg.origin()
	if err != nil || u == nil {
		return ""
	}
	address, _ := protocol.RelayTarget(u.String())
	return address
}

// Bind the selection to this exact intent, not just a reusable node name.
// The choice only carries locators. TLS and identity come from the original profile.
func relayChoices(rows []controller.ManagedRelayStatus, node string, targets []string, online bool, enrollment string) []relayChoice {
	var choices []relayChoice
	for _, row := range rows {
		r := row.Relay
		if !row.Managed || !row.Ready || row.Node == node || r.Validate() != nil {
			continue
		}
		for _, target := range targets {
			if target != r.Management.Target {
				continue
			}
			c := relayChoice{Node: row.Node, Method: r.Method, Management: r.Management.Address, Target: target}
			if online {
				if r.Enrollment == nil || r.Enrollment.Target != enrollment {
					continue
				}
				c.Enrollment = r.Enrollment.Address
			}
			raw, _ := json.Marshal([]string{row.Node, row.ID, row.Operation, r.Fingerprint()})
			c.Key = protocol.Digest(raw)
			choices = append(choices, c)
			break
		}
	}
	return choices
}

func selectRelay(choices []relayChoice, key, node, target string) (relayChoice, error) {
	for _, c := range choices {
		if key != "" && c.Key == key && c.Node != node && target != "" && target == c.Target {
			return c, nil
		}
	}
	return relayChoice{}, relayConflict()
}

func (p *panel) fillRelay(ctx context.Context, n protocol.NodeInventory, d *panelManagementPaths) error {
	rows, err := p.backup.store.ManagedRelays(ctx)
	if err != nil {
		return err
	}
	var v panelRelay
	for i := range rows {
		if rows[i].Node == n.Node && rows[i].State != "removed" {
			v.Statuses = append(v.Statuses, rows[i])
		}
	}
	if r := n.LastRuntime; r != nil && r.ManagementPaths != nil {
		target, _ := protocol.RelayTarget(r.ManagementPaths.ControllerURL)
		d.Choices = relayChoices(rows, n.Node, []string{target}, false, "")
		if n.Enrolled && !n.Revoked && r.ManagedRelay && n.WriterGeneration == n.ControllerWriterGeneration {
			// A node report alone must never authorize a forwarding destination.
			var catalog panelOnboardingView
			p.fillOnboardingProfiles(&catalog)
			for _, profile := range catalog.Profiles {
				if target != "" && profile.RelayTarget == target {
					v.Target = target
					v.Enrollment = p.relayEnrollment()
					break
				}
			}
		}
	}
	if len(v.Statuses) > 0 || v.Target != "" {
		d.Relay = &v
	}
	return nil
}

func (p *panel) relayInvitations(ctx context.Context, relay protocol.ManagedRelay) ([]string, error) {
	var pending []string
	entries, err := os.ReadDir(p.cfg.State)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		id, ok := strings.CutPrefix(entry.Name(), "onboarding-independent-")
		if !ok || !entry.IsDir() || !diagnostic.ValidRequestID(id) {
			continue
		}
		rec, e := p.loadIndependentRecord(id)
		if e != nil {
			return nil, e
		}
		_, cfg, e := rec.Profile.validate(rec.Profile.Directory)
		if e != nil {
			return nil, e
		}
		matches := false
		for _, ep := range relay.Endpoints() {
			for _, addr := range append([]string{rec.EnrollmentDialAddress, cfg.ControllerDialAddress}, cfg.ControllerAlternateAddresses...) {
				if protocol.RelayLocator(addr) == protocol.RelayLocator(ep.Address) || protocol.RelayLocator(addr) == protocol.RelayLocator(ep.Listen) {
					matches = true
				}
			}
		}
		if !matches {
			continue
		}
		response, e := p.independentResponse(id)
		if e != nil {
			return nil, e
		}
		if response != nil {
			obs, e := p.backup.store.ObserveRegistration(ctx, cfg.Epoch, response.Registration)
			if e != nil {
				return nil, e
			}
			if obs.State == "enrolled" {
				// A Join can precede the first authenticated route report.
				// Keep showing the original invitation until the store owns
				// the observed route, even across a subsequent nil report.
				reported, err := p.backup.store.HasReportedManagementPath(ctx, cfg.Node)
				if err != nil {
					return nil, err
				}
				if reported {
					continue
				}
			} else if obs.State != "pending" {
				continue
			}
		} else {
			cancelled, e := independentCancelled(p.independentDir(id))
			if e != nil {
				return nil, e
			}
			expiry, e := protocol.ParseRegistrationExpiry(rec.Profile.RegistrationExpiresAt)
			if e != nil {
				return nil, e
			}
			if cancelled || expiry.ExpiredAt(time.Now()) {
				continue
			}
		}
		pending = append(pending, cfg.Node+" / "+id)
	}
	return pending, nil
}

func relayIntent(v *panelRelay, node string, form url.Values) (relaySelection, error) {
	x := relaySelection{Node: node, Action: form.Get("relay_action"), Operation: "relay-" + diagnostic.NewRequestID()}
	if v == nil {
		return x, relayConflict()
	}
	if form.Get("expected") != "" {
		var s *controller.ManagedRelayStatus
		for i := range v.Statuses {
			if v.Statuses[i].Operation == form.Get("expected") {
				s = &v.Statuses[i]
				break
			}
		}
		if s == nil {
			return x, relayConflict()
		}
		if s.Operation != form.Get("expected") || s.State == "queued" || s.State == "dispatched" {
			return x, relayConflict()
		}
		x.Expected, x.ID, x.Relay = s.Operation, s.ID, s.Relay
		switch x.Action {
		case "remove":
			if !s.Managed || len(s.Dependents) > 0 {
				return x, relayConflict()
			}
		case "reconcile":
			if s.State != "uncertain" {
				return x, relayConflict()
			}
		case "ensure":
			if s.State == "uncertain" || v.Target != s.Relay.Management.Target || (s.Relay.Enrollment != nil && s.Relay.Enrollment.Target != v.Enrollment) {
				return x, relayConflict()
			}
		default:
			return x, relayConflict()
		}
	} else {
		if v.Target == "" || x.Action != "ensure" || form.Get("expected") != "" {
			return x, relayConflict()
		}
		x.ID = "relay-" + diagnostic.NewRequestID()
		endpoint := func(prefix, target string) protocol.RelayEndpoint {
			bind := strings.TrimSpace(form.Get(prefix + "_listen"))
			addr := strings.TrimSpace(form.Get(prefix + "_address"))
			if addr == "" {
				addr = bind
			}
			return protocol.RelayEndpoint{Listen: bind, Address: addr, Target: target}
		}
		x.Relay = protocol.ManagedRelay{Method: protocol.RelayTCP, Management: endpoint("management", v.Target)}
		if ep := endpoint("enrollment", v.Enrollment); ep.Listen != "" || ep.Address != "" {
			x.Relay.Enrollment = &ep
		}
	}
	if e := x.Relay.Validate(); e != nil {
		return x, diagnostic.Known("management_paths.relay", "validation", e)
	}
	return x, nil
}

func relaySignature(s panelSession, raw string) string {
	return operationSignature(s.ViewKey, "managed-relay:"+raw)
}

func (p *panel) relayAction(ctx context.Context, d *panelManagementPaths, form url.Values, s panelSession) error {
	if s.ViewKey == "" || d.Relay == nil {
		return relayConflict()
	}
	v := d.Relay
	x, err := relayIntent(v, d.Node, form)
	if err != nil {
		return err
	}
	if x.Action == "remove" {
		x.Pending, err = p.relayInvitations(ctx, x.Relay)
		if err != nil {
			return err
		}
	}
	if form.Get("action") == "relay_review" {
		raw, _ := json.Marshal(x)
		v.Review, v.Raw, v.Signature = &x, string(raw), relaySignature(s, string(raw))
		return nil
	}
	raw := form.Get("selection")
	var signed relaySelection
	if form.Get("confirm") != "yes" || !hmac.Equal([]byte(relaySignature(s, raw)), []byte(form.Get("signature"))) || json.Unmarshal([]byte(raw), &signed) != nil {
		return relayConflict()
	}
	x.Operation = signed.Operation
	if x.Expected == "" {
		x.ID = signed.ID
	}
	current, _ := json.Marshal(x)
	if string(current) != raw {
		return relayConflict()
	}
	return p.backup.store.EnqueueManagedRelay(ctx, d.Node, x.ID, x.Operation, x.Action, x.Relay, x.Expected, "panel-owner:"+p.cfg.Owner)
}

// Serialize invitation publication with relay removal on this panel. Never
// hold this lock across SSH acquisition, installation or any remote execution.
func (p *panel) publishWithRelay(ctx context.Context, record independentOnboardingRecord, key string) error {
	p.relayMu.Lock()
	defer p.relayMu.Unlock()
	if key != "" {
		_, cfg, e := record.Profile.validate(record.Profile.Directory)
		if e != nil {
			return e
		}
		target, _ := protocol.RelayTarget(cfg.ControllerURL)
		rows, e := p.backup.store.ManagedRelays(ctx)
		if e != nil {
			return e
		}
		choices := relayChoices(rows, cfg.Node, []string{target}, onlineIndependentMode(record.Mode), p.relayEnrollment())
		c, e := selectRelay(choices, key, cfg.Node, target)
		if e != nil || c.Management != cfg.ControllerDialAddress || c.Enrollment != record.EnrollmentDialAddress {
			return relayConflict()
		}
	}
	return p.publishIndependentRecord(ctx, record)
}
