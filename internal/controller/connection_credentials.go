package controller

import (
	"context"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// ConnectionCredentialReference is a retained resource reference, not
// credential material, a live inventory or proof of native availability.
type ConnectionCredentialReference struct {
	Reference string `json:"reference"`
	Resource  string `json:"resource"`
}

func (s *Store) ListConnectionCredentialReferences(ctx context.Context, q BrowseQuery) (BrowsePage[ConnectionCredentialReference], error) {
	if q.accessBinding == "" {
		q.accessBinding = "connection-credential-reference"
	}
	return s.connectionCredentialReferences(ctx, q)
}

func (s *Store) connectionCredentialReferences(ctx context.Context, q BrowseQuery) (BrowsePage[ConnectionCredentialReference], error) {
	out := BrowsePage[ConnectionCredentialReference]{Items: []ConnectionCredentialReference{}}
	if !protocol.ValidID(q.Node) || (q.Engine != "backhaul" && q.Engine != "frp") {
		return out, ErrBrowseQuery
	}
	page, err := s.listResources(ctx, q, true)
	if err != nil {
		return out, err
	}
	out.Epoch, out.WriterGeneration, out.AsOf, out.NextCursor = page.Epoch, page.WriterGeneration, page.AsOf, page.NextCursor
	for _, row := range page.Items {
		if protocol.ValidID(row.credentialReference) {
			out.Items = append(out.Items, ConnectionCredentialReference{Reference: row.credentialReference, Resource: row.Resource})
		}
	}
	return out, nil
}

// Use the existing authority read scope, not an inventory or creation
// grant. A denied or unavailable advisory read does not restrict manual
// input, automatic generation, or the separately authorized operation.
func (h *HumanAccess) ConnectionCredentialReferences(ctx context.Context, session HumanAccessSession, q BrowseQuery) (BrowsePage[ConnectionCredentialReference], error) {
	out := BrowsePage[ConnectionCredentialReference]{Items: []ConnectionCredentialReference{}}
	p, err := h.store.humanSessionPrincipal(ctx, session)
	if err != nil {
		return out, err
	}
	q, err = p.browseActions("authority", q, false, "connection-credential-reference", "")
	if err != nil {
		return out, err
	}
	return h.store.connectionCredentialReferences(ctx, q)
}
