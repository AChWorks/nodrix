package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The original installation/identity document remains intact, including
// all local-only source definitions. The protected optional override
// selects only the documented collection settings for the next start.
func telemetryConfigurationFilename(path string) string { return path + ".telemetry.json" }
func baseTelemetryConfiguration(c agentConfig) protocol.TelemetryConfiguration {
	raw := c.Telemetry
	var compact bytes.Buffer
	if omittedJSON(raw) {
		raw = []byte("null")
	} else if json.Compact(&compact, raw) == nil {
		raw = compact.Bytes()
	}
	return protocol.TelemetryConfiguration{Node: c.Node, Epoch: c.Epoch, BaseSHA256: protocol.Digest(raw)}
}

func readTelemetryConfiguration(path string, c agentConfig) (protocol.TelemetryConfiguration, error) {
	base := baseTelemetryConfiguration(c)
	var selection protocol.TelemetryConfiguration
	err := config(telemetryConfigurationFilename(path), &selection)
	if errors.Is(err, os.ErrNotExist) {
		return base, nil
	}
	if err != nil {
		return base, diagnostic.Wrap("telemetry.configuration.read", err)
	}
	if selection.Validate() != nil || selection.Node != base.Node || selection.Epoch != base.Epoch || selection.BaseSHA256 != base.BaseSHA256 || selection.Override == nil {
		return base, operatorError("telemetry.configuration", "retained collection selection differs from local configuration; inspect and explicitly inherit or select settings again")
	}
	return selection, nil
}

// Apply only named typed fields, preserving independent native details.
// The returned config may be used for local probe ownership even when
// periodic collection is explicitly disabled.
func selectedTelemetry(c agentConfig, selection protocol.TelemetryConfiguration) (*telemetryConfig, bool, error) {
	if selection.Validate() != nil || selection.Node != c.Node || selection.Epoch != c.Epoch || selection.BaseSHA256 != baseTelemetryConfiguration(c).BaseSHA256 {
		return nil, false, errors.New("telemetry configuration selection changed")
	}
	o := selection.Override
	if o == nil {
		tc, err := parseTelemetry(c.Telemetry)
		return tc, tc != nil && err == nil, err
	}
	if !o.Enabled && o.SampleDelay == "" {
		tc, err := parseTelemetry(c.Telemetry)
		return tc, false, err
	}
	fields := map[string]json.RawMessage{}
	if !omittedJSON(c.Telemetry) {
		if err := json.Unmarshal(c.Telemetry, &fields); err != nil || fields == nil {
			return nil, false, errors.New("local telemetry document is not an object")
		}
	}
	put := func(k string, v any) { raw, _ := json.Marshal(v); fields[k] = raw }
	put("sample_delay", o.SampleDelay)
	put("sample_timeout", o.SampleTimeout)
	put("buffer_bytes", o.BufferBytes)
	for k, v := range map[string]*bool{"stl_links": o.STLLinks, "backhaul_runtime": o.BackhaulRuntime, "frp_runtime": o.FRPRuntime, "route_selection": o.RouteSelection} {
		if v != nil {
			put(k, *v)
		}
	}
	if o.NodeResources != nil {
		if !*o.NodeResources {
			delete(fields, "node_resources")
		} else if omittedJSON(fields["node_resources"]) {
			fields["node_resources"] = json.RawMessage(`{}`)
		}
	}
	if o.CapabilityInterval != nil {
		if *o.CapabilityInterval == "" {
			delete(fields, "engine_capabilities")
		} else {
			put("engine_capabilities", map[string]string{"interval": *o.CapabilityInterval})
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, false, err
	}
	tc, err := parseTelemetry(raw)
	return tc, o.Enabled && tc != nil && err == nil, err
}

func checkTelemetrySelection(c agentConfig, s protocol.TelemetryConfiguration) error {
	tc, enabled, err := selectedTelemetry(c, s)
	// Inheriting an already invalid optional local config or deliberately
	// disabling it must not mutate its definitions or prevent recovery.
	if o := s.Override; o != nil && o.Enabled {
		if !enabled || err != nil {
			return operatorError("telemetry.configuration", "selected collection settings cannot be loaded; inspect local telemetry configuration")
		}
		if o.NodeResources != nil && *o.NodeResources && tc.NodeResources == nil {
			return operatorError("telemetry.configuration", "local node resource settings are invalid; correct them locally or select another source")
		}
	}
	return nil
}

func saveTelemetryConfigurationLocked(ctx context.Context, path string, desired protocol.TelemetryConfiguration, expected string, lock *managementPathsLock) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var c agentConfig
	if err := config(path, &c); err != nil {
		return err
	}
	base := baseTelemetryConfiguration(c)
	if desired.Validate() != nil || desired.Node != base.Node || desired.Epoch != base.Epoch || desired.BaseSHA256 != base.BaseSHA256 {
		return operatorError("telemetry.configuration", "local configuration changed")
	}
	if err := checkTelemetrySelection(c, desired); err != nil {
		return err
	}
	if expected != "" {
		current, err := readTelemetryConfiguration(path, c)
		if err != nil {
			return err
		}
		if current.Fingerprint() == desired.Fingerprint() {
			return lock.dir.Sync()
		}
		if current.Fingerprint() != expected {
			return operatorError("telemetry.configuration", "saved collection selection changed; review current settings")
		}
	}
	name := filepath.Base(telemetryConfigurationFilename(path))
	if st, err := lock.root.Lstat(name); err == nil {
		if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return operatorError("telemetry.configuration", "existing selection must be protected and owned by the local configuration account")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if desired.Override == nil {
		if err := lock.root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		raw, err := json.MarshalIndent(desired, "", "  ")
		if err != nil {
			return err
		}
		tmp := ".nodrix-telemetry-" + diagnostic.NewRequestID()
		defer lock.root.Remove(tmp)
		if err = privatefs.WriteFile(lock.root, tmp, 0600, func(w io.Writer) error { _, e := w.Write(append(raw, '\n')); return e }); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = lock.root.Rename(tmp, name); err != nil {
			return err
		}
	}
	if err := lock.dir.Sync(); err != nil {
		return diagnostic.WithDetail("telemetry.configuration.publish", "publication_uncertain", "inspect the retained selection before retrying", err)
	}
	current, err := readTelemetryConfiguration(path, c)
	if err != nil {
		return err
	}
	if current.Fingerprint() != desired.Fingerprint() {
		return operatorError("telemetry.configuration", "published selection differs")
	}
	return nil
}
