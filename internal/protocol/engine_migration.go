package protocol

import "errors"

// A command selects opaque identities of exact locally configured artifacts
// and the existing owned incarnation. It never supplies executable paths,
// unit names, service accounts, credential values or a shell command.
const EngineMigrateAction = "engine_migrate"
const ResourceFeatureEngineMigration = "native_engine_migration"

type EngineMigration struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Revision string `json:"revision"`
}

func (m EngineMigration) Validate(v Resource) error {
	if (v.Engine != "frp" && v.Engine != "backhaul") || !ValidDigest(m.From) ||
		!ValidDigest(m.To) || m.From == m.To || !ValidDigest(m.Revision) {
		return errors.New("exact distinct native engine selections and managed revision required")
	}
	return nil
}
