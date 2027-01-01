package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// The guided editor adds immutable destinations and exact policy revisions.
// It never retargets retained obligations or imports a caller-supplied
// endpoint override, credential, CA or file path into a loaded generation.
type alertChange struct {
	Action, ID, PolicyID                 string
	Rule                                 controller.ProbeHealthRule
	Interval, RetryInitial, RetryMaximum string
	BotID                                int64
	ChatID                               string
	Address, TLSMode, From, To, Username string
}

func reportedAlertProbe(v controller.ProbeDefinitionRow) controller.ProbeHealthSelection {
	if !v.Active || v.Actual == nil || v.Actual.Effective == nil {
		return controller.ProbeHealthSelection{}
	}
	return controller.ProbeHealthSelection{Node: v.Node, ID: v.ID, Origin: v.Actual.EffectiveOrigin(), Revision: v.Actual.EffectiveRevision()}
}

func (m *backupManager) changeAlerts(ctx context.Context, revision string, q alertChange) error {
	return m.apply(ctx, revision, func(fields map[string]json.RawMessage) error {
		if q.Action == "add_policy" {
			sel := q.Rule.Selection
			if err := q.Rule.Validate(); err != nil {
				return err
			}
			row, err := m.store.ReadProbeDefinition(ctx, sel.Node, sel.ID)
			if err != nil {
				return err
			}
			if scope := q.Rule.Connection; scope != nil {
				paths, e := m.store.AlertPaths(ctx, sel)
				if e != nil {
					return e
				}
				if !slices.ContainsFunc(paths, func(p controller.AlertPath) bool { return p.Scope == *scope }) {
					return controller.ErrConflict
				}
			}
			if reportedAlertProbe(row) != sel {
				return panelError("alerts.probe", "The reported check changed. Reload and select its current revision.")
			}
		}
		return q.edit(m.path, fields)
	})
}

// Only local administrators provision these files, bound to one provider
// identity. The directory is adjacent to the protected Controller config.
// Existing administrator-configured channels retain their own references.
func alertCredentialPath(config, name string) (string, error) {
	bad := panelError("alerts.credential", "Check the protected alert-credentials directory and the credential for this exact endpoint.")
	dir, err := filepath.Abs(filepath.Join(filepath.Dir(config), "alert-credentials"))
	if err != nil || filepath.Base(name) != name || !filepath.IsLocal(name) {
		return "", bad
	}
	private := func(info os.FileInfo) bool {
		uid := info.Sys().(*syscall.Stat_t).Uid
		return (uid == 0 || uid == uint32(os.Geteuid())) && info.Mode().Perm()&0027 == 0
	}
	d, err := os.Lstat(dir)
	if err != nil || !d.IsDir() || !private(d) {
		return "", bad
	}
	path := filepath.Join(dir, name)
	f, err := os.Lstat(path)
	if err != nil || !f.Mode().IsRegular() || !private(f) || f.Size() == 0 {
		return "", bad
	}
	return path, nil
}

func (q alertChange) channel(config string) (alertChannelWire, error) {
	c := alertChannelWire{ID: q.ID, Paused: true, Interval: q.Interval, RetryInitial: q.RetryInitial, RetryMaximum: q.RetryMaximum}
	switch q.Action {
	case "telegram":
		if q.BotID <= 0 {
			return c, panelError("alerts.bot", "Enter the numeric bot ID.")
		}
		token, err := alertCredentialPath(config, "telegram-"+strconv.FormatInt(q.BotID, 10)+".token")
		if err != nil {
			return c, err
		}
		c.Telegram = &controller.TelegramAlertConfig{BotID: q.BotID, ChatID: q.ChatID, TokenFile: token}
	case "smtp":
		host, port, err := net.SplitHostPort(q.Address)
		n, e := strconv.ParseUint(port, 10, 16)
		if err != nil || e != nil || host == "" || n == 0 || strings.ContainsAny(host, "/\\\x00\r\n\t ") {
			return c, panelError("alerts.endpoint", "Enter the SMTP server and port, such as mail.example.org:587.")
		}
		c.SMTP = &controller.SMTPAlertConfig{Address: q.Address, TLSMode: q.TLSMode, From: q.From, To: q.To, Username: q.Username}
		if q.Username != "" {
			if q.TLSMode != "tls" && q.TLSMode != "starttls" {
				return c, panelError("alerts.tls", "Choose TLS or STARTTLS for authenticated SMTP.")
			}
			c.SMTP.PasswordFile, err = alertCredentialPath(config, "smtp-"+q.Address+".password")
			if err != nil {
				return c, err
			}
		}
	default:
		return c, panelError("alerts.channel", "Choose Telegram or SMTP.")
	}
	return c, nil
}

func (q alertChange) edit(config string, fields map[string]json.RawMessage) error {
	bad := panelError("alerts.selection", "Check the selected policy, channel and route. Reload the current settings before trying again.")
	var policies []probeHealthScheduleWire
	if raw := fields["probe_health_policies"]; len(raw) > 0 && decodeConfig(bytes.NewReader(raw), &policies) != nil {
		return bad
	}
	pi := slices.IndexFunc(policies, func(p probeHealthScheduleWire) bool { return p.Policy.ID == q.PolicyID })
	switch q.Action {
	case "add_policy", "pause_policy", "resume_policy":
		if q.Action == "add_policy" {
			if pi >= 0 {
				return panelError("alerts.duplicate", "Choose a new policy name.")
			}
			p := controller.ProbeHealthPolicy{ID: q.PolicyID, Revision: diagnostic.NewRequestID(), Rule: q.Rule}
			if err := p.Validate(); err != nil {
				return err
			}
			policies = append(policies, probeHealthScheduleWire{Policy: p, Interval: q.Interval, Paused: true})
		} else {
			if pi < 0 {
				return bad
			}
			policies[pi].Paused = q.Action == "pause_policy"
		}
		setPolicy(fields, "probe_health_policies", policies)
		_, err := parseProbeHealthPolicies(fields["probe_health_policies"])
		return err
	}
	var c alertConfigWire
	if raw := fields["alerting"]; len(raw) > 0 {
		if decodeConfig(bytes.NewReader(raw), &c) != nil || c.Activation == "" {
			return bad
		}
	} else {
		if q.Action != "telegram" && q.Action != "smtp" {
			return bad
		}
		c.Activation = diagnostic.NewRequestID()
	}
	ci := slices.IndexFunc(c.Channels, func(ch alertChannelWire) bool { return ch.ID == q.ID })
	switch q.Action {
	case "telegram", "smtp":
		if ci >= 0 {
			return panelError("alerts.duplicate", "Choose a new channel name.")
		}
		ch, err := q.channel(config)
		if err != nil {
			return err
		}
		c.Channels = append(c.Channels, ch)
	case "enable", "disable":
		c.Enabled = q.Action == "enable"
	case "pause_channel", "resume_channel":
		if ci < 0 {
			return bad
		}
		c.Channels[ci].Paused = q.Action == "pause_channel"
	case "route", "unroute":
		if ci < 0 || pi < 0 {
			return bad
		}
		p := policies[pi].Policy
		route := controller.AlertRoute{Channel: q.ID, Match: controller.AlertMatch{Policy: p.ID, Revision: p.Revision, Events: []string{"open", "resolved"}}}
		i := slices.IndexFunc(c.Routes, func(r controller.AlertRoute) bool {
			return guidedAlertRoute(r) && r.Channel == q.ID && r.Match.Policy == p.ID && r.Match.Revision == p.Revision
		})
		if q.Action == "route" && i < 0 {
			c.Routes = append(c.Routes, route)
		} else if q.Action == "unroute" && i >= 0 {
			c.Routes = slices.Delete(c.Routes, i, i+1)
		} else {
			return bad
		}
	default:
		return bad
	}
	setPolicy(fields, "alerting", c)
	_, err := parseAlertConfiguration(fields["alerting"])
	return err
}

func guidedAlertRoute(r controller.AlertRoute) bool {
	m := r.Match
	return m.Policy != "" && m.Revision != "" && m.Node == "" && m.Resource == "" && m.Severity == "" && slices.Equal(m.Events, []string{"open", "resolved"})
}
