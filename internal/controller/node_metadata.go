package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type NodeMetadataChange struct {
	CatalogEdit
	Node   string            `json:"node"`
	Labels map[string]string `json:"labels"`
	Groups []string          `json:"groups"`
}

func normalizeNodeMetadata(v NodeMetadataChange) (NodeMetadataChange, error) {
	if !v.CatalogEdit.valid() || !protocol.ValidID(v.Node) || v.Labels == nil || v.Groups == nil {
		return v, catalogInvalid("node_metadata")
	}
	for k, value := range v.Labels {
		if strings.TrimSpace(k) == "" || strings.ContainsRune(k, 0) || strings.ContainsRune(value, 0) {
			return v, catalogInvalid("node_metadata")
		}
	}
	for _, g := range v.Groups {
		if !protocol.ValidID(g) {
			return v, catalogInvalid("node_metadata")
		}
	}
	v.Groups = append([]string{}, v.Groups...)
	slices.Sort(v.Groups)
	v.Groups = slices.Compact(v.Groups)
	return v, nil
}

// Labels and stable group IDs are organization metadata, never grants,
// node enrollment, health evidence or a policy to affect native resources.
func (s *Store) SaveNodeMetadata(ctx context.Context, v NodeMetadataChange, actor string) (out protocol.NodeMetadata, err error) {
	v, err = normalizeNodeMetadata(v)
	if err != nil || actor == "" {
		return out, catalogInvalid("node_metadata")
	}
	digest, err := catalogDigest(v, actor)
	if err != nil {
		return out, diagnostic.Wrap("node_metadata.digest", err)
	}
	err = s.catalogWrite(ctx, "node_metadata", v.Node, v.WriterGeneration, func(tx pgx.Tx) error {
		var node string
		if e := tx.QueryRow(ctx, "SELECT id FROM nodes WHERE id=$1", v.Node).Scan(&node); e != nil {
			return diagnostic.Wrap("node_metadata.node", e)
		}
		var revision int64
		var oldDigest string
		e := tx.QueryRow(ctx, "SELECT revision,change_sha256 FROM node_metadata WHERE node=$1", v.Node).Scan(&revision, &oldDigest)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return diagnostic.Wrap("node_metadata.read", e)
		}
		retry, e := v.CatalogEdit.next("node_metadata", revision, oldDigest, digest)
		if e != nil {
			return e
		}
		if !retry {
			_, e = tx.Exec(ctx, `INSERT INTO node_metadata(node,revision,labels,groups,updated_by,change_sha256)
VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(node) DO UPDATE SET revision=excluded.revision,labels=excluded.labels,groups=excluded.groups,updated_by=excluded.updated_by,change_sha256=excluded.change_sha256,updated_at=clock_timestamp()`,
				v.Node, v.ExpectedRevision+1, v.Labels, v.Groups, actor, digest)
			if e != nil {
				return diagnostic.Wrap("node_metadata.save", e)
			}
		}
		e = tx.QueryRow(ctx, "SELECT revision,labels,groups,updated_at,updated_by FROM node_metadata WHERE node=$1", v.Node).
			Scan(&out.Revision, &out.Labels, &out.Groups, &out.UpdatedAt, &out.UpdatedBy)
		return diagnostic.Wrap("node_metadata.readback", e)
	})
	return
}

// The same projection is used for exact inventory and keyset browsing.
const nodeMetadataJSON = "CASE WHEN m.node IS NOT NULL THEN jsonb_build_object('revision',m.revision,'labels',m.labels,'groups',m.groups,'updated_at',m.updated_at,'updated_by',m.updated_by) END"

func decodeNodeMetadata(raw []byte) (*protocol.NodeMetadata, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out protocol.NodeMetadata
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, diagnostic.Wrap("node_metadata.decode", err)
	}
	if out.Revision <= 0 || out.Labels == nil || out.Groups == nil {
		return nil, diagnostic.Known("node_metadata.decode", "integrity", errors.New("invalid retained node metadata"))
	}
	return &out, nil
}
