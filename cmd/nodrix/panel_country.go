package main

import (
	"context"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func knownPanelCountry(labels map[string]string) controller.NodeCountry {
	return controller.KnownNodeCountry(labels)
}

type panelNodePlace struct {
	Code, Name, Location, Flag string
}

func (v panelPage) NodePlace(n protocol.NodeInventory) panelNodePlace {
	place := panelNodePlace{Location: panelNodeLocation(n)}
	if n.Metadata != nil {
		c := knownPanelCountry(n.Metadata.Labels)
		if c.Code != "" {
			place.Code, place.Name = c.Code, c.English
			if v.Lang == "fa" {
				place.Name = c.Persian
			}
			place.Flag = (guidedUpdateNode{CountryCode: c.Code}).Flag()
			// Keep the operator's city and other qualifiers. Replace only a
			// recognized country token with the localized country name.
			var parts []string
			for _, part := range strings.FieldsFunc(place.Location, func(r rune) bool { return r == ',' || r == '،' }) {
				part = strings.TrimSpace(part)
				if part != "" && !strings.EqualFold(part, c.English) && part != c.Persian {
					parts = append(parts, part)
				}
			}
			place.Location = strings.Join(append(parts, place.Name), " · ")
		}
	}
	if place.Location == "" {
		place.Location = panelText(v.Lang, "nx_place_unknown")
	}
	return place
}

func (v panelPage) InventoryNode(id string) protocol.NodeInventory {
	if v.Inventory != nil {
		if n, ok := v.Inventory.labels[id]; ok {
			return n
		}
	}
	return protocol.NodeInventory{Node: id}
}

func (p *panel) loadInventoryLabels(ctx context.Context, v *panelPage, s panelSession, ids []string) {
	if len(ids) == 0 {
		return
	}
	if v.Inventory == nil {
		v.Inventory = &panelInventory{}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	var err error
	if s.Human != nil {
		v.Inventory.labels, err = p.humanAccess.PathNodeLabels(ctx, *s.Human, ids)
	} else {
		v.Inventory.labels, err = p.backup.store.PathNodeLabels(ctx, ids)
	}
	if err != nil {
		// Keep the authorized association and the canonical ID when
		// supplemental location evidence is unavailable.
		v.Inventory.labels = nil
		v.Inventory.LabelsUnavailable = true
	}
}

func (v panelPage) InventoryCountries() []controller.NodeCountry {
	list := controller.NodeCountries()
	collator := inventoryCollator(v.Lang)
	slices.SortFunc(list, func(a, b controller.NodeCountry) int {
		if v.Lang == "fa" {
			return collator.CompareString(a.Persian, b.Persian)
		}
		return collator.CompareString(a.English, b.English)
	})
	return list
}

func (v panelPage) CountryPlace(country string) panelNodePlace {
	n := protocol.NodeInventory{Metadata: &protocol.NodeMetadata{Labels: map[string]string{"country": country}}}
	place := v.NodePlace(n)
	if place.Flag == "" && strings.TrimSpace(country) != "" {
		place.Location = country
	}
	return place
}

// Build once from the authorized board snapshot. A language change affects
// the visible label, never the set matched by a name, ISO code or location.
func (v panelPage) OverviewNodeTerms() map[string]string {
	if v.Human || v.Ops == nil || v.Ops.MonitoringOverview == nil {
		return nil
	}
	nodes := v.Ops.MonitoringOverview.Fleet.Nodes.Items
	terms := make(map[string]string, len(nodes))
	for _, n := range nodes {
		if n.Metadata == nil {
			continue
		}
		c := knownPanelCountry(n.Metadata.Labels)
		terms[n.Node] = strings.Join([]string{panelNodeName(n), panelNodeLocation(n), c.Code, c.English, c.Persian}, " ")
	}
	return terms
}
