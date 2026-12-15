package controller

import (
	"context"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5/pgxpool"
)

// BackupSelectedRecoverySource consumes the operator-selected coherent
// configuration/material and existing initialized database. It does not
// start a Controller or initialize its schema. The caller chooses actual
// source configuration; this does not attest to another process's loaded
// configuration. The existing exported snapshot revalidates generation.
func BackupSelectedRecoverySource(ctx context.Context, dsn, epoch, destination string, material recovery.Material, options BackupOptions) (recovery.Manifest, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return recovery.Manifest{}, diagnostic.Wrap("recovery.source.parse", err)
	}
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return recovery.Manifest{}, diagnostic.Wrap("recovery.source.open", err)
	}
	defer p.Close()
	var actual string
	var version int
	var selectedGeneration *string
	if err := p.QueryRow(ctx, "SELECT epoch,schema_version,"+backupWriterColumn+" FROM public.controller_identity i WHERE singleton").Scan(&actual, &version, &selectedGeneration); err != nil {
		return recovery.Manifest{}, diagnostic.Wrap("recovery.source.identity", err)
	}
	generation, err := backupWriterIdentity(version, selectedGeneration)
	if err != nil {
		return recovery.Manifest{}, err
	}
	if !protocol.ValidID(epoch) || actual != epoch {
		return recovery.Manifest{}, writerConflict("backup_source", "selected source identity does not match the existing Controller database")
	}
	s := &Store{db: p, epoch: epoch, writerGeneration: generation}
	return s.CreateRecoveryBundle(ctx, destination, material, options)
}
