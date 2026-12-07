package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local installation administrator selects the trusted source and exact
// bytes. The browser only selects an already published catalog entry.
// It cannot supply a local path, executable, native plan or override a pin.
type localOnboardingPublishPlan struct {
	Catalog   string                  `json:"catalog"`
	ID        string                  `json:"id"`
	Selection *sshOnboardingSelection `json:"selection,omitempty"`
	Prepared  *localOnboardingBundle  `json:"prepared,omitempty"`
	Sources   map[string]string       `json:"sources"`
}

func loadOnboardingSelection(catalog, id string) (selected sshOnboardingSelection, revision string, err error) {
	if !filepath.IsAbs(catalog) || !protocol.ValidID(id) {
		return selected, "", onboardingError("catalog", "select an existing local onboarding catalog entry")
	}
	if err = panelPrivateDir(catalog, false); err != nil {
		return
	}
	dir := filepath.Join(catalog, id)
	if err = panelPrivateDir(dir, false); err != nil {
		return
	}
	raw, err := readConfigBytes(filepath.Join(dir, "selection.json"))
	if err != nil {
		return selected, "", err
	}
	if err = decodeConfig(bytes.NewReader(raw), &selected); err != nil {
		return selected, "", err
	}
	return selected, protocol.Digest(raw), nil
}

func publishLocalOnboarding(ctx context.Context, plan string, out io.Writer) (err error) {
	var p localOnboardingPublishPlan
	if err := readSelectedConfig(plan, &p); err != nil {
		return err
	}
	if !filepath.IsAbs(p.Catalog) || !protocol.ValidID(p.ID) {
		return onboardingError("catalog", "select a private local catalog and entry ID")
	}
	if (p.Selection == nil) == (p.Prepared == nil) || (p.Prepared != nil && len(p.Sources) != 0) {
		return onboardingError("catalog", "select one prepared bundle input or exact existing selection and sources")
	}
	if p.Prepared != nil {
		selected, sources, cleanup, compileErr := compileLocalOnboardingBundle(ctx, *p.Prepared)
		if compileErr != nil {
			return compileErr
		}
		defer func() { err = errors.Join(err, cleanup()) }()
		p.Selection, p.Sources = &selected, sources
	}
	return publishOnboardingSelection(ctx, p.Catalog, p.ID, *p.Selection, p.Sources, out)
}

func publishOnboardingSelection(ctx context.Context, catalog, id string, selected sshOnboardingSelection, sources map[string]string, out io.Writer) error {
	if !filepath.IsAbs(catalog) || !protocol.ValidID(id) {
		return onboardingError("catalog", "select a private local catalog and entry ID")
	}
	if err := selected.RemoteStage.Validate(); err != nil {
		return err
	}
	if err := selected.TargetPeer.Validate(); err != nil {
		return err
	}
	if selected.JumpPeer != nil {
		if err := selected.JumpPeer.Validate(); err != nil {
			return err
		}
	}
	if !filepath.IsAbs(selected.LocalStage) || !protocol.ValidID(selected.Node) || !protocol.ValidID(selected.ControllerEpoch) {
		return onboardingError("catalog", "select an absolute local stage, node and Controller epoch")
	}
	if err := panelPrivateDir(catalog, true); err != nil {
		return err
	}
	// Reject a changed entry before creating another local stage. The
	// final no-replace publication also handles concurrent publishers.
	raw, err := json.Marshal(selected)
	if err != nil {
		return err
	}
	_, prior, err := loadOnboardingSelection(catalog, id)
	if err == nil && prior != protocol.Digest(raw) {
		return onboardingError("catalog", "existing catalog entry differs; select the original or a new entry")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A complete exact local stage can be reused. Never overwrite or
	// complete a partial or conflicting stage.
	if _, err := os.Lstat(selected.LocalStage); errors.Is(err, os.ErrNotExist) {
		if _, err = deployment.Stage(ctx, selected.LocalStage, selected.RemoteStage.Selection, sources); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	o, err := newSSHOnboarding(ctx, selected)
	if err != nil {
		return err
	}
	raw, err = json.Marshal(o.selected)
	if err != nil {
		return err
	}
	destination := filepath.Join(catalog, id)
	_, err = privatefs.Publish(ctx, destination, "deployment.onboarding.catalog", ".onboarding-", func(root *os.Root, _ string) error {
		return privatefs.WriteFile(root, "selection.json", 0600, func(w io.Writer) error {
			_, err := w.Write(raw)
			return err
		})
	})
	if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	_, revision, err := loadOnboardingSelection(catalog, id)
	if err != nil {
		return err
	}
	if revision != protocol.Digest(raw) {
		return onboardingError("catalog", "existing catalog entry differs; select the original or a new entry")
	}
	return emitRecovery(out, map[string]string{"id": id, "revision": revision, "node": o.selected.Node, "operation": o.worker.Operation})
}
