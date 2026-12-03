package agent

import (
	"context"
	"errors"
	"log/slog"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type probeCatalogTicket struct {
	sequence int64
	digest   string
}
type probeCatalogProof struct {
	version uint64
	digest  string
}

func (s *Syncer) publishProbeCatalog(ctx context.Context, ticket probeCatalogTicket) error {
	if ticket.sequence <= 0 {
		return nil
	}
	version := s.j.probeChange.Load()
	if proof := s.catalogProof.Load(); proof != nil && proof.version == version && proof.digest == ticket.digest {
		return nil
	}
	cfg := s.j.probeControl.Load()
	if cfg == nil {
		return nil
	}
	defs, err := s.j.listProbeConfigurations(ctx, cfg)
	if err != nil {
		return err
	}
	if version != s.j.probeChange.Load() {
		return nil
	} // a later poll reoffers
	c := protocol.ProbeCatalog{Version: protocol.Version, Node: s.j.node, Epoch: s.j.epoch, WriterGeneration: s.j.writerGeneration, Known: cfg.known, Sampling: cfg.sampling, Definitions: defs}
	if err = c.Validate(); err != nil {
		return err
	}
	digest := c.Digest()
	if digest != ticket.digest {
		var ack struct {
			Digest string `json:"digest"`
		}
		if err = s.request(ctx, "POST", "/v1/probe-catalog", protocol.ProbeCatalogPublication{PollSequence: ticket.sequence, Catalog: c}, &ack); err != nil {
			return err
		}
		if ack.Digest != digest {
			return errors.New("probe catalog acknowledgement mismatch")
		}
	}
	s.catalogProof.Store(&probeCatalogProof{version, digest})
	return nil
}

func (s *Syncer) runProbeCatalog(ctx context.Context) {
	var lastFailure string
	for {
		select {
		case <-ctx.Done():
			return
		case ticket := <-s.catalogReady:
			attempt, cancel := context.WithTimeout(ctx, s.c.RequestTimeout)
			err := s.publishProbeCatalog(attempt, ticket)
			cancel()
			if err == nil {
				lastFailure = ""
				continue
			}
			if ctx.Err() != nil {
				return
			}
			key := syncFailureKey(err)
			if key != lastFailure {
				slog.WarnContext(ctx, "probe catalog synchronization unavailable", "node", s.j.node, "error", err.Error())
				lastFailure = key
			}
		}
	}
}
