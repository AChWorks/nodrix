package controller

import (
	"context"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// PanelJobConnection is an optional owner navigation hint. Match the indexed
// stage reference, then verify the retained child against a real pair plan.
// A missing, ambiguous or unreadable relationship cannot establish a link.
func (s *Store) PanelJobConnection(ctx context.Context, c protocol.Command, owner string) string {
	if owner == "" || c.Validate() != nil {
		return ""
	}
	ref := CreationOperationRef{ID: c.ID, Fingerprint: c.Fingerprint()}
	var id string
	if err := s.db.QueryRow(ctx, `SELECT min(workflow_id) FROM creation_workflow_stages
 WHERE selection->'operations' @> jsonb_build_array(jsonb_build_object('id',$1::text,'fingerprint',$2::text))
 HAVING count(*)=1`, ref.ID, ref.Fingerprint).Scan(&id); err != nil {
		return ""
	}
	status, err := s.ReadPanelCreation(ctx, id, owner)
	if err != nil || status.Plan.Pair == nil || status.History.ID != id {
		return ""
	}
	for _, stage := range status.History.Stages {
		for _, child := range stage.Children {
			if child.Reference == ref && child.Job != nil {
				return id
			}
		}
	}
	return ""
}

// These are trusted in-process application entry points for the existing
// authenticated human panel. The caller supplies the loaded configuration
// owner, never a browser-provided actor or a session credential. The
// panel owns session/CSRF and exact signed review before confirmation.
func (s *Store) PreviewPanelCreationPair(ctx context.Context, d PairCreationDraft, owner string) (CreationOwnerReview, error) {
	if owner == "" {
		return CreationOwnerReview{}, accessDenied()
	}
	p, err := d.submission()
	if err != nil {
		return CreationOwnerReview{}, err
	}
	return s.previewHumanCreation(ctx, p, creationPanelActor(owner), creationPanelOwnerOrigin)
}

func (s *Store) PreviewPanelCreationCorrection(ctx context.Context, d CreationCorrectionDraft, owner string) (CreationOwnerReview, error) {
	if owner == "" {
		return CreationOwnerReview{}, accessDenied()
	}
	return s.previewHumanCorrection(ctx, d, creationPanelActor(owner), creationPanelOwnerOrigin)
}

func (s *Store) ConfirmPanelCreation(ctx context.Context, review CreationOwnerReview, owner string) (CreationPlanRecord, error) {
	actor := creationPanelActor(owner)
	return s.confirmHumanCreation(ctx, review, actor, creationPanelOwnerOrigin, creationPanelAuthorizer(actor, owner))
}

func (s *Store) ReadPanelCreation(ctx context.Context, id, owner string) (CreationOwnerStatus, error) {
	if owner == "" {
		return CreationOwnerStatus{}, accessDenied()
	}
	return s.readHumanCreation(ctx, id, nil, owner)
}
