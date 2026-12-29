package controller

import "context"

// ReadDoctorConnections looks up declared membership for just the exact
// selected record. This Owner panel supplement does not expand the
// delegated Doctor response or infer membership from a similar name.
func (s *Store) ReadDoctorConnections(ctx context.Context, sel InspectSelection) ([]MonitoringInstanceConnection, error) {
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	member := CreationPairMember{Selection: sel}
	if err = s.readPairMemberRecord(ctx, tx, &member); err != nil || member.RecordState != "retained_match" {
		return nil, err
	}
	key := accessPair{sel.Node, sel.Resource}
	var page MonitoringInstancePage
	page.Items = []MonitoringInstance{{Node: sel.Node, Resource: sel.Resource}}
	if err = s.supplementInstanceConnections(ctx, tx, &page, nil, map[accessPair]int{key: 0}, map[accessPair]InspectSelection{key: sel}); err != nil {
		return nil, err
	}
	return page.Items[0].Connections, tx.Commit(ctx)
}
