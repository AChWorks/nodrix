package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/privatefs"
)

// Select the ordinary initial IP endpoint, independent of the machine
// mTLS identity. Explicit external certificates and existing HTTPS ingress
// continue to use the existing panel configuration contract.
func initialPanelEndpoint(p *panelConfig, address string, listenSelected bool) (string, error) {
	ip := net.ParseIP(address)
	if ip == nil || ip.IsUnspecified() {
		return "", panelError("initial_ip", "Select the actual server IP address for initial HTTPS access.")
	}
	if p.Cert != "" || p.Key != "" || p.ACMEDomain != "" {
		return "", panelError("initial_ip", "Select initial IP TLS or an existing certificate/ACME configuration.")
	}
	if !listenSelected {
		p.Listen = ":7788"
	}
	_, port, err := net.SplitHostPort(p.Listen)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 {
		return "", panelError("initial_ip", "Select the actual nonzero dashboard listener port.")
	}
	if p.PublicURL == "" {
		p.PublicURL = "https://" + net.JoinHostPort(ip.String(), port)
	} else {
		// A deliberately selected external port (for example NAT) need
		// not equal the native bind port. Retain that existing origin
		// contract; only the authenticated IP identity must match.
		origin, e := p.origin()
		if e != nil || origin.Scheme != "https" || !ip.Equal(net.ParseIP(origin.Hostname())) {
			return "", panelError("initial_ip", "The selected HTTPS public origin must match the initial IP identity.")
		}
		if external := origin.Port(); external != "" {
			n, e := strconv.ParseUint(external, 10, 16)
			if e != nil || n == 0 {
				return "", panelError("initial_ip", "Select the actual nonzero public dashboard port.")
			}
		}
	}
	// Validate the complete configuration before any provisioning. These
	// two temporary absolute selections are replaced by the actual store
	// generation before the ordinary listener check and publication.
	p.Cert = filepath.Join(p.State, "initial-panel-tls", certificates.CertificateFile)
	p.Key = filepath.Join(p.State, "initial-panel-tls", certificates.KeyFile)
	return ip.String(), p.validate()
}

func prepareInitialPanelTLS(ctx context.Context, state, address string) (certificates.Metadata, error) {
	var out certificates.Metadata
	if err := deployment.TrustedInstallDirectory(state); err != nil {
		return out, err
	}
	root := filepath.Join(state, "initial-panel-tls")
	// The private first-install store is published only with a complete
	// qualified generation. Exact retries reuse the selected certificate,
	// rather than replacing the user's authenticated trust anchor.
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		_, err = privatefs.Publish(ctx, root, "panel.initial_tls", ".nodrix-panel-tls-", func(stage *os.Root, _ string) error {
			_, e := runLocalCertificate(ctx, "certificate-provision", localCertificatePlan{Store: stage.Name(), Method: "self_signed", Names: []string{address}})
			return e
		})
		if err != nil && !errors.Is(err, os.ErrExist) {
			return out, err
		}
	} else if err != nil {
		return out, err
	}
	entries, err := certificates.Inventory(ctx, root, uint32(os.Geteuid()))
	if err != nil {
		return out, err
	}
	if len(entries) != 1 || entries[0].Metadata == nil {
		return out, panelError("initial_ip", "Initial TLS material is unavailable or ambiguous; inspect retained material or explicitly select a certificate.")
	}
	out = *entries[0].Metadata
	if !out.CurrentlyValid || len(out.IPAddresses) != 1 || out.IPAddresses[0] != address || len(out.DNSNames) != 0 {
		return certificates.Metadata{}, panelError("initial_ip", "Retained initial TLS identity differs or is no longer valid; select the original IP or explicitly select new TLS material.")
	}
	return out, nil
}
