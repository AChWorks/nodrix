package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/AChWorks/nodrix/internal/controller"
)

type engineModeKey struct{ node, resource string }

func (v panelPage) EngineMode(node, resource string) *controller.EngineInstanceMode {
	return v.EngineModes[engineModeKey{node, resource}]
}

func (p *panel) loadEngineModes(ctx context.Context, v *panelPage, s panelSession, rows []controller.ResourceInventory) {
	if len(rows) == 0 {
		return
	}
	var modes []controller.EngineInstanceMode
	var err error
	if s.Human != nil {
		modes, err = p.humanAccess.ReadEngineInstanceModes(ctx, *s.Human, rows)
	} else {
		modes, err = p.backup.store.ReadEngineInstanceModes(ctx, rows)
	}
	if err != nil {
		v.EngineModesFailed = true
		return
	}
	v.EngineModes = make(map[engineModeKey]*controller.EngineInstanceMode, len(modes))
	for i := range modes {
		mode := &modes[i]
		v.EngineModes[engineModeKey{mode.Node, mode.Resource}] = mode
	}
}

func (p *panel) loadEngineDiscovery(ctx context.Context, r *http.Request, v *panelPage, s panelSession, q controller.BrowseQuery) {
	var page controller.BrowsePage[controller.MonitoringInstanceDiscovery]
	var err error
	cursor := r.URL.Query().Get("discovery_cursor")
	if s.Human != nil {
		page, err = p.humanAccess.ReadEngineDiscovery(ctx, *s.Human, q.Node, cursor, q.Limit)
	} else {
		page, err = p.backup.store.ReadEngineDiscovery(ctx, q.Node, cursor, q.Limit)
	}
	if errors.Is(err, controller.ErrDenied) {
		return
	}
	if err != nil {
		v.EngineDiscoveryFailed = true
		return
	}
	v.EngineDiscovery = &page
	if page.NextCursor != "" {
		values := r.URL.Query()
		values.Set("discovery_cursor", page.NextCursor)
		v.EngineDiscoveryNext = r.URL.Path + "?" + values.Encode()
	}
}
