package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Preparation is a private local file operation, not provisioning, service
// activation, enrollment, CA creation, or a database initialization.
type localConfigurationPlan struct {
	Role      deployment.Role `json:"role"`
	Mode      string          `json:"mode"`
	Source    string          `json:"source"`
	Directory string          `json:"directory"`
}

type localConfigurationResult struct {
	Role          deployment.Role                       `json:"role"`
	Mode          string                                `json:"mode"`
	Path          string                                `json:"configuration_path"`
	Identity      artifact.Identity                     `json:"configuration_identity"`
	UID           uint32                                `json:"uid"`
	GID           uint32                                `json:"gid"`
	State         string                                `json:"state"`
	Prerequisites *installationApplicationPrerequisites `json:"prerequisites,omitempty"`
}

// Check the TCP port without opening a listener or resolving the host.
// Numeric port zero and local service names are valid listen selections.
func validListenAddress(address string) bool {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	_, err = net.LookupPort("tcp", port)
	return err == nil
}

func validateConfigurationPreparation(role deployment.Role, mode string, raw []byte, directory string) (string, error) {
	if !identityDirectory(directory) {
		return "", lifecycleArgument("select a new absolute configuration directory")
	}
	switch role {
	case deployment.ControllerRole:
		c, err := decodeControllerRuntimeConfig(raw)
		if err != nil || mode != "controller" || !protocol.ValidID(c.Epoch) || !filepath.IsAbs(c.Socket) {
			return "", lifecycleArgument("select valid Controller configuration, epoch, socket and request settings")
		}
		if !validListenAddress(c.Listen) {
			return "", lifecycleArgument("select a Controller listen host:port")
		}
		for _, path := range []string{c.TLS.Cert, c.TLS.Key, c.TLS.CA} {
			if !filepath.IsAbs(path) {
				return "", lifecycleArgument("select existing or planned absolute TLS material paths")
			}
		}
		return "controller.json", nil
	case deployment.AgentRole:
		var c agentConfig
		if err := decodeConfig(bytes.NewReader(raw), &c); err != nil || !protocol.ValidID(c.Node) || !protocol.ValidID(c.Epoch) || !filepath.IsAbs(c.Socket) || !filepath.IsAbs(c.Journal) || c.EffectTimeout <= 0 || c.RequestBytes <= 0 {
			return "", lifecycleArgument("select valid Agent identity, journal, socket and effect settings")
		}
		if _, err := agentRegistry(c); err != nil {
			return "", lifecycleArgument("review selected Agent adapter configuration")
		}
		switch mode {
		case "local-only":
			if c.ControllerURL != "" {
				return "", lifecycleArgument("local-only configuration must not select a Controller")
			}
		case "enrolled", "identity-template":
			// Reuse the existing identity template validation, without
			// publishing a key, certificate, join token or registration.
			if _, _, err := renderNodeIdentityConfig(raw, directory); err != nil || !filepath.IsAbs(c.TLS.CA) {
				return "", lifecycleArgument("select trusted HTTPS Controller, CA and positive synchronization settings")
			}
			if mode == "identity-template" {
				return "agent-template.json", nil
			}
			for _, path := range []string{c.TLS.Cert, c.TLS.Key, c.JoinFile} {
				if !filepath.IsAbs(path) {
					return "", lifecycleArgument("select absolute existing node identity paths")
				}
			}
		default:
			return "", lifecycleArgument("select local-only, enrolled or identity-template")
		}
		return "agent.json", nil
	default:
		return "", lifecycleArgument("select Controller or Agent")
	}
}

// Common ordinary fresh runtime settings, not fixed runtime policy.
// Custom configurations retain their selected budgets and capabilities.
const ordinaryRequestBytes = 1048576
const ordinaryRequestTimeout = 5 * time.Second

func ordinaryAgentRuntimeDefaults(requestBytes int64, requestTimeout time.Duration, fresh bool) map[string]any {
	fields := map[string]any{"socket": "/run/nodrix-agent/api.sock", "journal": "/var/lib/nodrix-agent/journal.db",
		"request_bytes": requestBytes, "request_timeout": requestTimeout.String(), "effect_timeout": "60s",
		"poll_interval": "2s", "parallelism": 1}
	if fresh {
		fields["managed_engine_provisioning"] = true
		fields["certificates"] = "/var/lib/nodrix-agent/certificates"
		// New ordinary profiles need a recent discovery snapshot for the
		// optional connection planner. Reuse the existing collector/spool,
		// with editable capacity sampling and passive checks of managed
		// engines. No probe targets or active tests are created here.
		// Existing/custom configurations (including explicit disable) are
		// never changed by this defaults function.
		fields["telemetry"] = map[string]any{
			"sample_delay": "30s", "sample_timeout": "30s", "buffer_bytes": 4 * ordinaryRequestBytes,
			"node_resources":      map[string]any{"filesystem_paths": []string{"/"}},
			"engine_capabilities": map[string]any{"interval": "10m"},
			"stl_links":           true, "backhaul_runtime": true, "frp_runtime": true,
		}
	}
	return fields
}

func prepareLocalConfiguration(ctx context.Context, role deployment.Role, mode string, raw []byte, directory string) (localConfigurationResult, error) {
	r, err := publishLocalConfiguration(ctx, role, mode, raw, directory)
	if err != nil || mode == "identity-template" {
		return r, err
	}
	// Observe as the actual preparation account. No readiness claim
	// for another service user or the systemd sandbox is implied.
	observed, err := inspectInstallationApplication(ctx, installationProbeRequest{Role: role, Config: r.Path, Configuration: r.Identity, UID: r.UID, GID: r.GID})
	r.Prerequisites = &observed
	return r, err
}

// Native first installation already owns prerequisite observation;
// share only the exact protected configuration publication there.
func publishLocalConfiguration(ctx context.Context, role deployment.Role, mode string, raw []byte, directory string) (localConfigurationResult, error) {
	name, err := validateConfigurationPreparation(role, mode, raw, directory)
	if err != nil {
		return localConfigurationResult{}, err
	}
	r := localConfigurationResult{Role: role, Mode: mode, Path: filepath.Join(directory, name), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), State: "not_published"}
	r.Identity, err = artifact.Hash(ctx, bytes.NewReader(raw))
	if err != nil {
		return r, err
	}
	published, err := privatefs.Publish(ctx, directory, "deployment.configuration", ".nodrix-config-", func(root *os.Root, _ string) error {
		return identityWrite(root, name, raw)
	})
	if published {
		r.State = "configuration_published"
		if mode == "identity-template" {
			r.State = "identity_template_published"
		}
	}
	if err != nil {
		return r, err
	}
	_, actual, err := deployment.ReadApplicationConfiguration(ctx, r.Path, r.UID)
	if err != nil || actual != r.Identity {
		return r, diagnostic.Known("deployment.configuration.readback", "observation", errors.New("published configuration requires reconciliation"))
	}
	return r, nil
}
