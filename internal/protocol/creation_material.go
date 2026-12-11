package protocol

import "errors"

const ResourceFeatureCreationMaterial = "creation_material_v1"
const CommandCreationMaterialVersion = 12

// CreationMaterial identifies automatically provisioned native inputs. It
// contains only selections, not credential bytes. The workflow retains one
// shared token per selected resource, and role-local TLS/admin material.
type CreationMaterial struct {
	WorkflowID      string `json:"workflow_id"`
	Token           bool   `json:"token,omitempty"`
	CertificateName string `json:"certificate_name,omitempty"`
	Registration    bool   `json:"registration,omitempty"`
}

// MaterialBundle is carried only with the authenticated Agent's exact job
// dispatch, never in the durable public command or receipt.
type MaterialBundle map[string][]byte

func (m CreationMaterial) Reference(r Resource, node, purpose string) string {
	if purpose == "token" {
		node = ""
	}
	return "material-" + Digest([]byte(m.WorkflowID+"\x00"+r.Key()+"\x00"+node+"\x00"+purpose))
}

// References validates that generated inputs are exactly the selected native
// references; explicit local inputs retain their original meaning.
func (m CreationMaterial) References(r Resource, node string) (map[string]string, error) {
	refs := map[string]string{}
	bad := errors.New("invalid generated native material selection")
	if !ValidID(m.WorkflowID) || !ValidID(node) || (!m.Token && m.CertificateName == "" && !m.Registration) {
		return nil, bad
	}
	var token, cert, key, registration string
	switch {
	case r.Engine == "backhaul" && r.Backhaul != nil:
		token = r.Backhaul.Credential
		if r.Backhaul.Role == BackhaulServer && r.Backhaul.TLS != nil {
			cert, key = r.Backhaul.TLS.Certificate, r.Backhaul.TLS.Key
		}
	case r.Engine == "frp" && r.FRP != nil:
		token = r.FRP.Credential
		if r.FRP.Server != nil {
			cert, key = r.FRP.Server.TLS.Certificate, r.FRP.Server.TLS.Key
			if r.FRP.Server.Registration != nil {
				registration = r.FRP.Server.Registration.Credential
			}
		}
	default:
		return nil, bad
	}
	if m.Token {
		if token != m.Reference(r, node, "token") {
			return nil, bad
		}
		refs["token"] = token
	}
	if m.CertificateName != "" {
		if cert != m.Reference(r, node, "certificate") || key != m.Reference(r, node, "key") {
			return nil, bad
		}
		refs["certificate"], refs["key"] = cert, key
	}
	if m.Registration {
		if registration != m.Reference(r, node, "registration") {
			return nil, bad
		}
		refs["registration"] = registration
	}
	return refs, nil
}

func (c Command) validateCreationMaterial() error {
	if c.CreationMaterial == nil {
		return nil
	}
	if c.Action != "ensure" || c.QuickPairing != nil || c.CreationCleanup != nil || c.Path != nil || c.RouteTransition != nil || c.EngineMigration != nil || c.InstanceLifecycle != nil || c.CertificateApplication != nil || c.CertificateRecovery != nil || c.ConfigurationApplication != nil || c.ConfigurationRecovery != nil || c.STLTuning != nil {
		return errors.New("generated material requires ordinary native creation")
	}
	_, err := c.CreationMaterial.References(c.Resource, c.Node)
	return err
}

func (c Command) ValidateMaterialBundle(bundle MaterialBundle) error {
	if c.CreationMaterial == nil {
		if len(bundle) != 0 {
			return errors.New("unexpected native material delivery")
		}
		return nil
	}
	refs, err := c.CreationMaterial.References(c.Resource, c.Node)
	if err != nil {
		return err
	}
	if len(refs) != len(bundle) {
		return errors.New("incomplete native material delivery")
	}
	for _, ref := range refs {
		if len(bundle[ref]) == 0 {
			return errors.New("missing selected native material")
		}
	}
	return nil
}

func (m CreationMaterial) RetainSelected(r Resource, node string) *CreationMaterial {
	if m.Token {
		check := m
		check.CertificateName = ""
		check.Registration = false
		if _, err := check.References(r, node); err != nil {
			m.Token = false
		}
	}
	if m.CertificateName != "" {
		check := m
		check.Token = false
		check.Registration = false
		if _, err := check.References(r, node); err != nil {
			m.CertificateName = ""
		}
	}
	if m.Registration {
		check := m
		check.Token = false
		check.CertificateName = ""
		if _, err := check.References(r, node); err != nil {
			m.Registration = false
		}
	}
	if !m.Token && m.CertificateName == "" && !m.Registration {
		return nil
	}
	return &m
}
