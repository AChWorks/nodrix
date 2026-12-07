package recovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// ExternalReference is a trusted operator declaration of how to recover
// material that is not owned by this archive (for example a protected
// secret-store entry, service file backup, CA signer or deployment record).
// Locator is opaque, never interpreted as a path, URL, command or credential.
// It belongs in the private payload, not the public manifest or diagnostics.
// A declaration does not certify existence, authenticity or access.
type ExternalReference struct {
	Scope   string `json:"scope"`
	Locator string `json:"locator"`
}

const (
	ReferenceDatabaseConnection = "database_connection"
	ReferenceNativeClient       = "native_database_client"
	ReferenceDatabaseCluster    = "database_cluster"
	ReferenceAgentTrust         = "agent_trust"
	ReferenceCASigning          = "ca_signing"
	ReferenceDeployment         = "deployment"
	ReferenceAgentLocalState    = "agent_local_state"
	ReferenceProvider           = "provider_credentials"
	ReferenceSSHCredentialKey   = "ssh_credential_key"
)

// Allow operator-defined scopes and locator schemes. No scheme is resolved
// and there is no imposed provider, path, count, or length requirement.
func validateExternalReferences(refs []ExternalReference) error {
	if refs == nil {
		return invalid("references", "expected an explicit external reference array")
	}
	for _, ref := range refs {
		if !utf8.ValidString(ref.Scope) || !utf8.ValidString(ref.Locator) || strings.TrimSpace(ref.Scope) == "" || strings.TrimSpace(ref.Locator) == "" {
			return invalid("references", "external reference needs a nonempty UTF-8 scope and locator")
		}
	}
	return nil
}

func decodeExternalReferences(raw []byte) ([]ExternalReference, error) {
	if !utf8.Valid(raw) {
		return nil, invalid("references", "external references must be UTF-8 JSON")
	}
	var refs []ExternalReference
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&refs); err != nil {
		return nil, diagnostic.Wrap("recovery.decode_references", err)
	}
	var extra any
	if !errors.Is(d.Decode(&extra), io.EOF) {
		return nil, invalid("references", "expected one external reference array")
	}
	if err := validateExternalReferences(refs); err != nil {
		return nil, err
	}
	return refs, nil
}
