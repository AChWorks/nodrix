package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/AChWorks/nodrix/internal/controller"
)

type inventoryKey struct{ node, resource string }

func (v panelPage) InventoryInstance(node, resource string) *controller.MonitoringInstance {
	return v.InventoryInstances[inventoryKey{node, resource}]
}

func (p *panel) loadInventoryInstances(ctx context.Context, v *panelPage, s panelSession, page controller.BrowsePage[controller.ResourceInventory]) {
	if len(page.Items) == 0 {
		return
	}
	var items []controller.MonitoringInstance
	var err error
	if s.Human != nil {
		items, err = p.humanAccess.ReadInventoryInstances(ctx, *s.Human, page)
	} else {
		items, err = p.backup.store.ReadInventoryInstances(ctx, page)
	}
	if err != nil {
		v.InventoryInstancesFailed = true
		return
	}
	v.InventoryInstances = make(map[inventoryKey]*controller.MonitoringInstance, len(items))
	for i := range items {
		item := &items[i]
		v.InventoryInstances[inventoryKey{item.Node, item.Resource}] = item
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
	var ids []string
	if err == nil {
		v.EngineDiscovery = &page
		for _, row := range page.Items {
			ids = append(ids, row.Node)
		}
		if page.NextCursor != "" {
			values := r.URL.Query()
			values.Set("discovery_cursor", page.NextCursor)
			v.EngineDiscoveryNext = r.URL.Path + "?" + values.Encode()
		}
	} else if !errors.Is(err, controller.ErrDenied) {
		v.EngineDiscoveryFailed = true
	}
	// A resource reader may have no discovery grant. Resolve only names
	// independently authorized for the rows that will actually be shown.
	if v.InventoryView() != "discovery" {
		if v.Human && v.HumanView != nil {
			for _, row := range v.HumanView.Resources {
				ids = append(ids, row.Node)
			}
		} else if v.Ops != nil {
			for _, row := range v.Ops.Resources {
				ids = append(ids, row.Node)
			}
		}
	}
	p.loadInventoryLabels(ctx, v, s, ids)
}
