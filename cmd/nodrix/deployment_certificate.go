package main

import (
	"context"
	"os"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// This structured local command is a provisioning consumer, not a new
// remote authority surface. The issuer and engine remain independent.
type localCertificatePlan struct {
	Store       string   `json:"store"`
	Method      string   `json:"method,omitempty"`
	Names       []string `json:"names,omitempty"`
	Validity    duration `json:"validity,omitempty"`
	Certificate string   `json:"certificate,omitempty"`
	Key         string   `json:"key,omitempty"`
	Generation  string   `json:"generation,omitempty"`
}

func runLocalCertificate(ctx context.Context, action string, p localCertificatePlan) (certificates.Metadata, error) {
	var out certificates.Metadata
	if action == "certificate-inspect" {
		if p.Method != "" || p.Certificate != "" || p.Key != "" || p.Validity != 0 || len(p.Names) != 0 {
			return out, lifecycleArgument("inspection selects only store and generation")
		}
		_, key, result, err := certificates.Load(p.Store, p.Generation, uint32(os.Geteuid()))
		defer clear(key)
		return result, diagnostic.Wrap("certificates.inspect", err)
	}
	if p.Generation != "" {
		return out, lifecycleArgument("provisioning publishes a new or equivalent certificate generation")
	}
	var cert, key []byte
	var err error
	switch p.Method {
	case "self_signed":
		if p.Certificate != "" || p.Key != "" {
			return out, lifecycleArgument("self-signed generation does not import a source pair")
		}
		life := time.Duration(p.Validity)
		if life == 0 {
			life = 365 * 24 * time.Hour
		}
		cert, key, err = certificates.SelfSigned(p.Names, life, time.Now())
	case "import":
		if p.Validity != 0 {
			return out, lifecycleArgument("import retains the selected certificate validity")
		}
		cert, err = certificates.ReadSelected(p.Certificate, false)
		if err == nil {
			key, err = certificates.ReadSelected(p.Key, true)
		}
	default:
		return out, lifecycleArgument("select self_signed or import")
	}
	defer clear(key)
	if err != nil {
		return out, diagnostic.Wrap("certificates.provision.material", err)
	}
	out, err = certificates.Publish(ctx, p.Store, cert, key, p.Names)
	return out, diagnostic.Wrap("certificates.provision.publish", err)
}
