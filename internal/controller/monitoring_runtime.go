package controller

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Same redacted inventory evidence and Controller clock as the fleet
// page, for a selected node independently of its history/capacity grants.
type MonitoringNodeSnapshot struct {
	Node  protocol.NodeInventory
	Epoch string
	AsOf  time.Time
}

func (s *Store) ReadMonitoringNode(ctx context.Context, node string) (MonitoringNodeSnapshot, error) {
	return s.readMonitoringNode(ctx, node, nil)
}
func (h *HumanAccess) ReadMonitoringNode(ctx context.Context, session HumanAccessSession, node string) (MonitoringNodeSnapshot, error) {
	return h.store.readMonitoringNode(ctx, node, &session)
}
func (s *Store) readMonitoringNode(ctx context.Context, node string, session *HumanAccessSession) (MonitoringNodeSnapshot, error) {
	var out MonitoringNodeSnapshot
	if !protocol.ValidID(node) {
		return out, ErrBrowseQuery
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	var principal *accessPrincipal
	if session != nil {
		a, e := s.readHumanSession(ctx, tx, *session)
		if e != nil {
			return out, e
		}
		b, e := a.binding("web")
		if e != nil {
			return out, e
		}
		p := a.principal(b, nil)
		if e = p.require("node", node, "*", ""); e != nil {
			return out, e
		}
		principal = &p
	}
	n, err := s.inventoryFrom(ctx, tx, node)
	if principal != nil {
		err = principal.recordError("node", err)
	}
	if err != nil {
		return out, err
	}
	out = MonitoringNodeSnapshot{Node: n, Epoch: s.epoch, AsOf: at}
	if err = tx.Commit(ctx); err != nil {
		return MonitoringNodeSnapshot{}, diagnostic.Wrap("monitoring.node.commit", err)
	}
	return out, nil
}
