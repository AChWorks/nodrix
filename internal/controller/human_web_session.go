package controller

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A proof is valid only for this browser challenge and the current native
// account. No client grants, password verifier or store pointer is serialized.
func (s *Store) humanWebProof(a humanAccountRecord, challenge [32]byte) []byte {
	mac := hmac.New(sha256.New, []byte(a.password))
	_ = json.NewEncoder(mac).Encode([]any{"nodrix-human-web-v1", challenge, a.ID, s.writerGeneration, a.authorityGeneration, a.passwordGeneration})
	return mac.Sum(nil)
}

func (s *Store) HumanWebProof(ctx context.Context, session HumanAccessSession, challenge [32]byte) ([]byte, error) {
	a, err := s.readHumanSession(ctx, s.db, session)
	if err != nil {
		return nil, err
	}
	return s.humanWebProof(a, challenge), nil
}

func (s *Store) ResumeHumanWeb(ctx context.Context, id string, challenge [32]byte, proof []byte) (HumanAccessSession, error) {
	if !protocol.ValidID(id) {
		return HumanAccessSession{}, accessDenied()
	}
	a, err := s.humanAccount(ctx, s.db, id, false)
	if errors.Is(err, pgx.ErrNoRows) {
		return HumanAccessSession{}, accessDenied()
	}
	if err != nil {
		return HumanAccessSession{}, err
	}
	if !a.Enabled || !hmac.Equal(proof, s.humanWebProof(a, challenge)) {
		return HumanAccessSession{}, accessDenied()
	}
	session := HumanAccessSession{s, a.ID, s.writerGeneration, a.authorityGeneration, a.passwordGeneration}
	if _, err = s.humanSessionPrincipal(ctx, session); err != nil {
		return HumanAccessSession{}, err
	}
	return session, nil
}
