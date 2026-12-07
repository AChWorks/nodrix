package main

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The selected local Agent owns the private key and one-use join file.
// Compose the existing TLS/configuration and registration contracts without
// issuing credentials, opening the Journal or contacting a Controller.
// A prepared registration is not admission, enrollment or writer handover.
func prepareLocalEnrollment(ctx context.Context, p localLifecyclePlan) (protocol.NodeRegistration, error) {
	if p.Binding == nil || p.Binding.Role != deployment.AgentRole || p.RegistrationExpiresAt == "" {
		return protocol.NodeRegistration{}, lifecycleArgument("select one Agent configuration/account and registration expiration")
	}
	b := p.Binding
	_, id, err := deployment.ReadApplicationConfiguration(ctx, b.Config, b.UID)
	if err != nil {
		return protocol.NodeRegistration{}, err
	}
	if p.ExpectedConfiguration != (artifact.Identity{}) && id != p.ExpectedConfiguration {
		return protocol.NodeRegistration{}, lifecycleArgument("selected enrollment configuration differs from independently accepted identity")
	}
	result, err := observeSelectedApplication(ctx, installationProbeRequest{
		Role: b.Role, Config: b.Config, Configuration: id, UID: b.UID, GID: b.GID,
		RegistrationExpiresAt: p.RegistrationExpiresAt, RegistrationEpoch: p.RegistrationEpoch,
	})
	if err != nil {
		return protocol.NodeRegistration{}, err
	}
	if result.Registration == nil {
		return protocol.NodeRegistration{}, lifecycleArgument("selected local registration was not observed")
	}
	return *result.Registration, nil
}

func prepareAgentRegistration(raw []byte, expiry, expectedEpoch string) (protocol.NodeRegistration, error) {
	var c agentConfig
	if err := decodeConfig(bytes.NewReader(raw), &c); err != nil {
		return protocol.NodeRegistration{}, diagnostic.Wrap("deployment.enrollment_configuration", err)
	}
	if !protocol.ValidID(c.Node) || !protocol.ValidID(c.Epoch) {
		return protocol.NodeRegistration{}, lifecycleArgument("select the existing Agent node and epoch identities")
	}
	if expectedEpoch != "" && c.Epoch != expectedEpoch {
		return protocol.NodeRegistration{}, lifecycleArgument("selected Agent configuration has a different Controller epoch")
	}
	if _, err := time.Parse(time.RFC3339, expiry); err != nil {
		return protocol.NodeRegistration{}, lifecycleArgument("select a registration expiration in RFC3339 format")
	}
	// Expiration is evaluated by the actual Controller's admission clock.
	// Do not impose a second local-clock validity policy on offline prep.
	tls, err := loadTLS(c.TLS, false)
	if err != nil {
		return protocol.NodeRegistration{}, diagnostic.Wrap("deployment.enrollment_tls", err)
	}
	secret, err := agent.ReadJoinCredential(c.JoinFile)
	if err != nil {
		return protocol.NodeRegistration{}, err
	}
	if !protocol.ValidJoinSecret(secret) {
		return protocol.NodeRegistration{}, diagnostic.Known("deployment.enrollment_credential", "validation",
			errors.New("selected join credential does not meet existing Controller join admission"))
	}
	// Match the actual certificate sent by the Agent and the exact
	// trimmed secret used by Syncer.joinVia. Never return either secret,
	// private key, PEM data, or the configured Controller URL.
	return protocol.NodeRegistration{
		Node: c.Node, ExpiresAt: expiry,
		CertificateSHA256: protocol.Digest(tls.config.Certificates[0].Certificate[0]),
		JoinSHA256:        protocol.Digest([]byte(secret)),
	}, nil
}
