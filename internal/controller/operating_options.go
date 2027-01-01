package controller

import (
	"errors"
	"math"
	"time"
)

// OperatingOptions controls local projections and newly issued material.
// Zero selects the deployment default. None of these change admission or retention.
type OperatingOptions struct {
	NodePreview                int64 `json:"node_preview,omitempty"`
	ConnectionPreview          int64 `json:"connection_preview,omitempty"`
	LinkPreview                int64 `json:"link_preview,omitempty"`
	JobPreview                 int64 `json:"job_preview,omitempty"`
	FindingPreview             int64 `json:"finding_preview,omitempty"`
	ContactAgeSeconds          int64 `json:"contact_age_seconds,omitempty"`
	InterfaceWindowSeconds     int64 `json:"interface_window_seconds,omitempty"`
	BackhaulCertificateSeconds int64 `json:"backhaul_certificate_seconds,omitempty"`
}

func (o OperatingOptions) Validate() error {
	for _, n := range []int64{o.NodePreview, o.LinkPreview, o.JobPreview} {
		if n < 0 || n == math.MaxInt64 {
			return errors.New("operating: preview sizes must leave room for one SQL lookahead row")
		}
	}
	if o.ConnectionPreview < 0 || o.FindingPreview < 0 {
		return errors.New("operating: negative preview size")
	}
	for _, n := range []int64{o.ContactAgeSeconds, o.InterfaceWindowSeconds, o.BackhaulCertificateSeconds} {
		if n < 0 || n > math.MaxInt64/int64(time.Second) {
			return errors.New("operating: invalid duration in seconds")
		}
	}
	return nil
}

// ConfigureOperatingOptions is called after config validation before serving.
func (s *Store) ConfigureOperatingOptions(o OperatingOptions) { s.operating = o }

func (s *Store) operatingDefaults() OperatingOptions {
	o := s.operating
	if o.NodePreview == 0 {
		o.NodePreview = 64
	}
	if o.ConnectionPreview == 0 {
		o.ConnectionPreview = 64
	}
	if o.LinkPreview == 0 {
		o.LinkPreview = 8
	}
	if o.JobPreview == 0 {
		o.JobPreview = 8
	}
	if o.FindingPreview == 0 {
		o.FindingPreview = 8
	}
	if o.ContactAgeSeconds == 0 {
		o.ContactAgeSeconds = int64(DefaultDiscoveryPolicy().ContactMaxAge / time.Second)
	}
	if o.InterfaceWindowSeconds == 0 {
		o.InterfaceWindowSeconds = 86400
	}
	if o.BackhaulCertificateSeconds == 0 {
		o.BackhaulCertificateSeconds = 365 * 86400
	}
	return o
}
