package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local admission composes the already installed exact artifacts with the
// existing Agent configuration. It grants no Controller command authority,
// never changes a running Agent, and never writes an engine's native state.
type localEngineConfigurationPlan struct {
	Source                string                 `json:"source"`
	ExpectedConfiguration artifact.Identity      `json:"expected_configuration"`
	Directory             string                 `json:"directory"`
	Selections            []localEngineSelection `json:"selections"`
}

type localEngineSelection struct {
	Component      string                         `json:"component"`
	Selection      engine.NativeArtifactSelection `json:"selection"`
	InitialProfile json.RawMessage                `json:"initial_profile,omitempty"`
}

type localEngineSelectionResult struct {
	Component   string                         `json:"component"`
	Selection   engine.NativeArtifactSelection `json:"selection"`
	SelectionID string                         `json:"selection_id,omitempty"`
	Disposition string                         `json:"disposition"`
}

type localEngineConfigurationResult struct {
	SourceIdentity artifact.Identity            `json:"source_identity"`
	Selections     []localEngineSelectionResult `json:"selections,omitempty"`
	Configuration  *localConfigurationResult    `json:"configuration,omitempty"`
}

func enginePreparationError(class, detail string) error {
	return diagnostic.Known("deployment.engine_prepare", class, errors.New(detail))
}

type configurationObject map[string]json.RawMessage

// Preserve raw duration strings, optional deferred telemetry and unrelated
// profile fields. Config decoding accepts case-insensitive field names;
// avoid silently selecting one of multiple differently cased aliases.
func (o configurationObject) member(name string) (string, json.RawMessage, error) {
	found := ""
	for k := range o {
		if strings.EqualFold(k, name) {
			if found != "" {
				return "", nil, enginePreparationError("conflict", "ambiguous selected configuration field")
			}
			found = k
		}
	}
	if found == "" {
		return name, nil, nil
	}
	return found, o[found], nil
}

func (o configurationObject) set(name string, value any) error {
	key, _, err := o.member(name)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	o[key] = raw
	return nil
}

func absentConfiguration(raw json.RawMessage) bool {
	return len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func configurationProfile(raw json.RawMessage) (configurationObject, error) {
	var p configurationObject
	if err := decodeConfig(bytes.NewReader(raw), &p); err != nil || p == nil {
		return nil, enginePreparationError("validation", "select an existing or complete initial native profile")
	}
	return p, nil
}

// For existing Backhaul/FRP roles, append a choice, not a default or
// per-instance override. Only the ordinary engine_migrate operation can
// activate a new selection for an existing instance. A newly configured role
// has an initial default, not a fabricated migration from a missing engine.
func addNativeProfile(o configurationObject, name string, existing **nativeServiceConfig, selected localEngineSelection) (string, error) {
	_, raw, err := o.member(name)
	if err != nil {
		return "", err
	}
	initial := *existing == nil
	if initial {
		if !absentConfiguration(raw) {
			return "", enginePreparationError("conflict", "selected native profile differs from decoded configuration")
		}
		raw = selected.InitialProfile
	} else if !absentConfiguration(selected.InitialProfile) {
		return "", enginePreparationError("conflict", "initial profile cannot replace an existing native role")
	}
	fields, err := configurationProfile(raw)
	if err != nil {
		return "", err
	}
	s := selected.Selection
	if initial {
		var c nativeServiceConfig
		if err := decodeConfig(bytes.NewReader(raw), &c); err != nil {
			return "", enginePreparationError("validation", "invalid initial native role profile")
		}
		for key, value := range map[string]string{"binary": s.Binary, "digest": s.Digest, "template": s.Template, "template_digest": s.TemplateDigest} {
			_, prior, err := fields.member(key)
			if err != nil {
				return "", err
			}
			if !absentConfiguration(prior) {
				var previous string
				if json.Unmarshal(prior, &previous) != nil || (previous != "" && previous != value) {
					return "", enginePreparationError("conflict", "initial profile artifact differs from selected identity")
				}
			}
			if err := fields.set(key, value); err != nil {
				return "", err
			}
		}
		c.Binary, c.Digest, c.Template, c.TemplateDigest = s.Binary, s.Digest, s.Template, s.TemplateDigest
		*existing = &c
		return "initial_profile", o.set(name, fields)
	}
	c := *existing
	base := engine.NativeArtifactSelection{Binary: c.Binary, Digest: c.Digest, Template: c.Template, TemplateDigest: c.TemplateDigest}
	if base == s {
		return "already_configured", nil
	}
	for _, prior := range c.MigrationTargets {
		if prior == s {
			return "already_configured", nil
		}
	}
	c.MigrationTargets = append(c.MigrationTargets, s)
	if err := fields.set("migration_targets", c.MigrationTargets); err != nil {
		return "", err
	}
	return "migration_target_added", o.set(name, fields)
}

func selectSTLProfile(o configurationObject, c *agentConfig, selected localEngineSelection) (string, error) {
	_, raw, err := o.member("stl")
	if err != nil {
		return "", err
	}
	initial := c.STL == nil
	if initial {
		if !absentConfiguration(raw) {
			return "", enginePreparationError("conflict", "selected STL profile differs from decoded configuration")
		}
		raw = selected.InitialProfile
	} else if !absentConfiguration(selected.InitialProfile) {
		return "", enginePreparationError("conflict", "initial profile cannot replace the existing STL configuration")
	}
	fields, err := configurationProfile(raw)
	if err != nil {
		return "", err
	}
	if initial {
		var profile engine.STL
		if err := decodeConfig(bytes.NewReader(raw), &profile); err != nil {
			return "", enginePreparationError("validation", "invalid initial STL profile")
		}
		if (profile.Binary != "" && profile.Binary != selected.Selection.Binary) || (profile.Digest != "" && profile.Digest != selected.Selection.Digest) {
			return "", enginePreparationError("conflict", "initial STL profile differs from selected identity")
		}
		c.STL = &profile
	}
	if err := fields.set("binary", selected.Selection.Binary); err != nil {
		return "", err
	}
	if err := fields.set("digest", selected.Selection.Digest); err != nil {
		return "", err
	}
	c.STL.Binary, c.STL.Digest = selected.Selection.Binary, selected.Selection.Digest
	return "provider_selected_for_configuration", o.set("stl", fields)
}

// Derive a new configuration from the exact source, retaining the existing
// typed semantics. In particular re-encoding raw JSON must not change
// unrelated fields even in a document with ambiguous duplicate keys.
func renderEngineConfiguration(raw []byte, selections []localEngineSelection) ([]byte, string, []localEngineSelectionResult, error) {
	var c agentConfig
	if err := decodeConfig(bytes.NewReader(raw), &c); err != nil {
		return nil, "", nil, enginePreparationError("validation", "invalid selected Agent configuration")
	}
	o, err := configurationProfile(raw)
	if err != nil {
		return nil, "", nil, err
	}
	if len(selections) == 0 {
		return nil, "", nil, enginePreparationError("validation", "select one or more installed engine artifacts")
	}
	var results []localEngineSelectionResult
	seen := make(map[string]bool)
	for _, selected := range selections {
		s := selected.Selection
		result := localEngineSelectionResult{Component: selected.Component, Selection: s}
		if selected.Component == "stl" {
			if seen["stl"] || s.Template != "" || s.TemplateDigest != "" || !protocol.ValidDigest(s.Digest) {
				return nil, "", nil, enginePreparationError("validation", "select one exact installed STL provider without a unit template")
			}
			seen["stl"] = true
			result.Disposition, err = selectSTLProfile(o, &c, selected)
		} else {
			result.SelectionID = s.ID()
			if result.SelectionID == "" {
				return nil, "", nil, enginePreparationError("validation", "select an exact native executable and template identity")
			}
			switch selected.Component {
			case "backhaul":
				result.Disposition, err = addNativeProfile(o, "backhaul", &c.Backhaul, selected)
			case "frps", "frpc":
				_, rawFRP, e := o.member("frp")
				if e != nil {
					return nil, "", nil, e
				}
				frp := configurationObject{}
				if !absentConfiguration(rawFRP) {
					frp, e = configurationProfile(rawFRP)
					if e != nil {
						return nil, "", nil, e
					}
				}
				if c.FRP == nil {
					c.FRP = &frpConfig{}
				}
				if selected.Component == "frps" {
					result.Disposition, err = addNativeProfile(frp, "server", &c.FRP.Server, selected)
				} else {
					result.Disposition, err = addNativeProfile(frp, "client", &c.FRP.Client, selected)
				}
				if err == nil {
					err = o.set("frp", frp)
				}
			default:
				return nil, "", nil, enginePreparationError("validation", "unknown native engine component")
			}
		}
		if err != nil {
			return nil, "", nil, err
		}
		results = append(results, result)
	}
	next, err := json.Marshal(o)
	if err != nil {
		return nil, "", nil, err
	}
	var readback agentConfig
	if decodeConfig(bytes.NewReader(next), &readback) != nil {
		return nil, "", nil, enginePreparationError("conflict", "prepared configuration no longer decodes")
	}
	// Marshal the typed values for comparison only, never as configuration
	// output: duration uses a custom string decoder, and RawMessage is
	// compacted by JSON encoding.
	expected, expectedErr := json.Marshal(c)
	actual, actualErr := json.Marshal(readback)
	if expectedErr != nil || actualErr != nil || !bytes.Equal(expected, actual) {
		return nil, "", nil, enginePreparationError("conflict", "prepared configuration changed unrelated decoded semantics")
	}
	mode := "local-only"
	if c.ControllerURL != "" {
		mode = "enrolled"
	}
	return next, mode, results, nil
}

func prepareLocalEngineConfiguration(ctx context.Context, p localEngineConfigurationPlan) (out localEngineConfigurationResult, err error) {
	raw, observed, err := deployment.ReadApplicationConfiguration(ctx, p.Source, uint32(os.Geteuid()))
	if err != nil {
		return out, err
	}
	out.SourceIdentity = observed
	if observed != p.ExpectedConfiguration {
		return out, enginePreparationError("conflict", "source configuration differs from selected exact identity")
	}
	next, mode, selections, err := renderEngineConfiguration(raw, p.Selections)
	if err != nil {
		return out, err
	}
	if _, err := validateConfigurationPreparation(deployment.AgentRole, mode, next, p.Directory); err != nil {
		return out, err
	}
	// Check all exact tuples before publication. Do not execute a binary
	// merely because it has a known version label or came from a store.
	for _, selected := range selections {
		s := selected.Selection
		if selected.Component == "stl" {
			err = engine.VerifyExecutable(ctx, s.Binary, s.Digest)
		} else {
			err = s.Verify(ctx)
		}
		if err != nil {
			return out, diagnostic.Wrap("deployment.engine_artifact", err)
		}
	}
	// Recheck the selected source after verification; output is still a
	// separate configuration, not a compare-and-swap of the active file.
	_, observed, err = deployment.ReadApplicationConfiguration(ctx, p.Source, uint32(os.Geteuid()))
	if err != nil {
		return out, err
	}
	if observed != p.ExpectedConfiguration {
		return out, enginePreparationError("conflict", "source configuration changed during preparation")
	}
	result, err := prepareLocalConfiguration(ctx, deployment.AgentRole, mode, next, p.Directory)
	out.Selections, out.Configuration = selections, &result
	return out, err
}
