package controller

import "context"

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
