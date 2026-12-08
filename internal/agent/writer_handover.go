package agent

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// StageWriterHandover is the migration consumer of the exact independently
// accepted, post-binding native artifact. No second archive copy, source
// runtime opening, pending-state rewrite or raw export file. A failed
// projection preserves otherwise valid staged native bytes but cannot
// return a usable handover. The caller independently establishes selected
// source ownership; a digest is not authentication or current liveness.
func StageWriterHandover(ctx context.Context, directory, destination string, expected recovery.AgentStateManifest) (out recovery.WriterHandover, err error) {
	// The new local snapshot format carries recipient-owned plaintext and
	// a private receiving key. A controller migration consumes the
	// existing SQLite-only artifact from node prepare, never those bytes.
	if expected.Version == 2 {
		return recovery.WriterHandover{}, diagnostic.Known("agent.writer_handover.artifact", "validation", errors.New("local private snapshot; select the node prepare migration artifact"))
	}
	out.Manifest = expected
	var projectionErr error
	err = stageOfflineState(ctx, directory, destination, expected, func(path string, component recovery.AgentStateComponent) {
		if component.Name != recovery.AgentJournalMember {
			return
		}
		if !journalSchemaBound(component.SchemaVersion) {
			projectionErr = diagnostic.Known("agent.writer_handover.binding", "conflict", errors.New("selected handover journal has no durable writer binding"))
			return
		}
		var ops []recovery.SavedWriterOperation
		evidence, e := readOfflineManagement(ctx, path, expected.Node, expected.Epoch, component.SchemaVersion, func(v recovery.SavedWriterOperation) { ops = append(ops, v) })
		if e != nil {
			projectionErr = e
			return
		}
		out.Generation, out.PreviousGeneration = evidence.WriterGeneration, evidence.PreviousWriterGeneration
		out.Resources, out.Operations = evidence.Resources, ops
	})
	if err != nil {
		return recovery.WriterHandover{}, err
	}
	if projectionErr != nil {
		return recovery.WriterHandover{}, projectionErr
	}
	if out.Generation == "" {
		return recovery.WriterHandover{}, diagnostic.Known("agent.writer_handover.binding", "conflict", errors.New("verified handover binding unavailable"))
	}
	return out, nil
}
