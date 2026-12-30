package controller

import "time"

type AutomaticTarget struct {
	Node     string             `json:"node,omitempty"`
	Service  string             `json:"service,omitempty"`
	Endpoint string             `json:"endpoint,omitempty"`
	Method   string             `json:"method"`
	Address  string             `json:"address"`
	Port     uint16             `json:"port,omitempty"`
	Bindings []InspectSelection `json:"-"`
	Report   *ExternalReport    `json:"report,omitempty"`
	Pending  *ExternalReport    `json:"pending,omitempty"`
	NextAt   time.Time          `json:"next_at,omitzero"`
}

type AutomaticPolicy struct {
	WriterGeneration string    `json:"writer_generation"`
	Revision         int64     `json:"revision"`
	Enabled          bool      `json:"enabled"`
	IntervalSeconds  int64     `json:"interval_seconds"`
	UpdatedAt        time.Time `json:"updated_at,omitzero"`
	UpdatedBy        string    `json:"updated_by,omitempty"`
}

type AutomaticChange struct {
	WriterGeneration string `json:"writer_generation"`
	ExpectedRevision int64  `json:"expected_revision"`
	Enabled          bool   `json:"enabled"`
	IntervalSeconds  int64  `json:"interval_seconds"`
	ConfirmPublic    bool   `json:"confirm_public"`
}

type AutomaticOverview struct {
	Policy  AutomaticPolicy   `json:"policy"`
	AsOf    time.Time         `json:"as_of"`
	Targets []AutomaticTarget `json:"targets"`
}
