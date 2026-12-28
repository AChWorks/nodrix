package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only the fresh, unpublished setup path performs this observation. Hold
// both sockets during the check so overlapping selections are detected by
// the same kernel semantics as the actual listeners, including dual stack.
// Closing these sockets is NOT a reservation or a public reachability test.
func preflightControllerListeners(ctx context.Context, p controllerHostSelection) error {
	var held []net.Listener
	defer func() {
		for _, l := range held {
			_ = l.Close()
		}
	}()
	for _, selected := range []struct{ field, stage, address string }{
		{"machine (-listen)", "machine", p.Listen}, {"dashboard (-panel-listen)", "dashboard", p.PanelListen},
	} {
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp", selected.address)
		if err == nil {
			held = append(held, l)
			continue
		}
		detail := fmt.Sprintf("Cannot bind selected %s TCP listener %s. Select an available local address/port and retry; existing services are unchanged.", selected.field, strconv.Quote(selected.address))
		detail += " Cause: " + diagnostic.Describe(err).Cause + "."
		if errors.Is(err, syscall.EADDRINUSE) {
			// An available ss may identify external listeners. Same-port
			// observations are context, not proof that every row conflicts.
			// No process arguments, credentials or unrelated ports are read.
			_, port, _ := net.SplitHostPort(selected.address)
			if ss, e := exec.LookPath("ss"); e == nil {
				if raw, e := exec.CommandContext(ctx, ss, "-H", "-ltnp", "sport", "=", ":"+port).Output(); e == nil && len(raw) != 0 {
					detail += " Observed TCP listeners on this port: " + strconv.Quote(strings.TrimSpace(string(raw)))
				}
			}
			_, machinePort, _ := net.SplitHostPort(p.Listen)
			if len(held) != 0 && machinePort == port {
				detail += " The selected machine listener may also overlap this address."
			}
		}
		return diagnostic.WithDetail("deployment.controller_setup.host_bind."+selected.stage, "unavailable", detail, err)
	}
	return nil
}

// Called with the intent lock held, after reading the retained intent.
// Reconciliation must update the caller's effective selection even if a
// later preflight fails and the operator chooses a dashboard retry.
func prepareRetainedControllerSelection(ctx context.Context, p *controllerHostSelection, intent *controllerHostIntent, intentPath, state string, credentials setupCredentials, selectionSource controllerSelectionSource, prompts io.Writer, checkUnpublished func() (bool, error)) (bool, error) {
	credentials.resume(p, intent.Selection)
	resumeControllerDashboardSelection(p, intent.Selection, selectionSource)
	if !protocol.ValidID(intent.Epoch) {
		return false, setupError("host_conflict", "retained setup identity is invalid; use native recovery")
	}
	unpublished, err := checkUnpublished()
	if err != nil {
		return false, err
	}
	if unpublished {
		if err = preflightControllerListeners(ctx, *p); err != nil {
			return unpublished, err
		}
		if err = preflightControllerPrerequisites(*p); err != nil {
			return unpublished, err
		}
	}
	if intent.Selection != *p {
		if !unpublished {
			return unpublished, setupError("host_conflict", "native installation has been published; preserve existing settings and use native configuration/recovery")
		}
		if err = correctUnpublishedControllerIntent(intentPath, state, *intent, *p); err != nil {
			return unpublished, err
		}
		intent.Selection = *p
		fmt.Fprintln(prompts, "Dashboard selection corrected. Retained installation identity and credentials preserved.")
	}
	return unpublished, nil
}

// Validate only explicit material here. Existing panelTLS owns the shared
// certificate/key pairing, current validity and origin-name checks.
func selectedHostPanelCertificate(p controllerHostSelection) panelConfig {
	return panelConfig{Cert: p.Certificate, Key: p.Key, PublicURL: p.PanelURL}
}

func preflightControllerPrerequisites(p controllerHostSelection) error {
	if p.Certificate != "" {
		if _, err := panelTLS(selectedHostPanelCertificate(p)); err != nil {
			return diagnostic.WithDetail("deployment.controller_setup.host_certificate", "configuration", "Cannot use the selected dashboard certificate/key. Check both paths, matching key, validity and dashboard hostname before retrying.", err)
		}
	}
	if p.DSNFile != "" {
		raw, err := readIdentityPrivate(p.DSNFile)
		if err != nil {
			return diagnostic.Wrap("deployment.controller_setup.host_database_file", err)
		}
		defer clear(raw)
		if len(strings.TrimSpace(string(raw))) == 0 {
			return setupError("host_database_file", "select a nonempty protected PostgreSQL DSN file")
		}
		return nil
	}
	if _, err := user.Lookup("postgres"); err != nil {
		var missing user.UnknownUserError
		if !errors.As(err, &missing) {
			return err
		}
		if p.NoPackageInstall {
			return setupError("host_prerequisite", "selected local PostgreSQL administrator is unavailable; select an existing database or allow native prerequisite installation")
		}
		if _, err = exec.LookPath("apt-get"); err != nil {
			return setupError("host_prerequisite", "install native PostgreSQL for this distribution or select an existing dedicated database")
		}
	}
	return nil
}

func runControllerSetupCertificateCheck(in io.Reader) error {
	var p panelConfig
	if err := decodeConfig(in, &p); err != nil {
		return err
	}
	if p.Cert == "" || p.Key == "" {
		return setupError("host_certificate", "select both dashboard certificate and key")
	}
	_, err := panelTLS(p)
	return err
}

// Changing the browser endpoint does not change the Controller's machine
// identity, artifact, database, credentials or installation ownership.
func sameControllerNonPanelSelection(prior, next controllerHostSelection) bool {
	prior.PanelListen, prior.PanelURL = next.PanelListen, next.PanelURL
	prior.Certificate, prior.Key = next.Certificate, next.Key
	prior.ACMEDomain, prior.ACMEEmail = next.ACMEDomain, next.ACMEEmail
	prior.AcceptACMETerms = next.AcceptACMETerms
	prior.DashboardIngress = next.DashboardIngress
	prior.DashboardInitialIP = next.DashboardInitialIP
	return prior == next
}

func controllerSetupUnpublished(ctx context.Context, intentDir, unit, unitPath string) (bool, error) {
	for _, path := range []string{filepath.Join(intentDir, "native"), unitPath} {
		if _, err := os.Lstat(path); err == nil {
			return false, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	check := exec.CommandContext(ctx, "systemctl", "--system", "show", "-p", "LoadState", "--value", "--", unit)
	value, err := check.Output()
	if err != nil || strings.TrimSpace(string(value)) != "not-found" {
		return false, setupError("host_conflict", "selected native service absence could not be established")
	}
	return true, nil
}

// A previous failed pre-panel preparation can retain the database, trust
// and initial password. Only browser fields are replaceable, only before
// either panel config or native publication. The caller holds the intent
// lock and has checked the proposed selection and native service absence.
func correctUnpublishedControllerIntent(intentPath, state string, intent controllerHostIntent, p controllerHostSelection) error {
	if !sameControllerNonPanelSelection(intent.Selection, p) {
		return setupError("host_conflict", "retained setup differs outside dashboard selection; reuse original installation arguments or use native recovery/configuration")
	}
	if _, err := os.Lstat(filepath.Join(state, "panel.json")); !errors.Is(err, os.ErrNotExist) {
		return setupError("host_conflict", "panel configuration already exists or its absence is unconfirmed; preserve it and use native configuration/recovery")
	}
	previous, err := readConfigBytes(intentPath)
	if err != nil {
		return err
	}
	var current controllerHostIntent
	if err = json.Unmarshal(previous, &current); err != nil {
		return err
	}
	if current != intent {
		return setupError("host_conflict", "retained setup selection changed; inspect and retry")
	}
	intent.Selection = p
	next, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	return replacePanelSettings(intentPath, previous, append(next, '\n'))
}
