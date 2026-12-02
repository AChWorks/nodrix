package recovery

// ClusterComparison compares the explicit, name-scoped catalog evidence,
// not native ACL results from different sessions/clusters. It is advisory:
// identical names or matching fields do not establish identity, intended
// role mappings, equivalent ACLs, or permission to modify either cluster.
type ClusterComparison struct {
	SourceState string                   `json:"source_state"`
	TargetState string                   `json:"target_state"`
	State       string                   `json:"state"`
	Entries     []ClusterComparisonEntry `json:"entries,omitempty"`
}

type ClusterComparisonEntry struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`           // role/tablespace name or grant member
	Role    string `json:"role,omitempty"` // parent for a grant
	Grantor string `json:"grantor,omitempty"`
	State   string `json:"state"`
}

func CompareCluster(deps *DependencyInventory, target *ClusterObservation) ClusterComparison {
	r := ClusterComparison{State: "unknown", SourceState: "legacy_unobserved", TargetState: "unobserved"}
	if target != nil {
		r.TargetState = target.State
	}
	if deps == nil {
		return r
	}
	if deps.Catalog == nil {
		r.SourceState = "catalog_unavailable"
		return r
	}
	if deps.Cluster == nil {
		r.SourceState = "legacy_unobserved"
		return r
	}
	source := deps.Cluster
	r.SourceState = source.State
	if source.State == "unavailable" || target == nil || target.State == "unavailable" {
		return r
	}
	r.State = "observed_match"
	add := func(e ClusterComparisonEntry) {
		r.Entries = append(r.Entries, e)
		switch e.State {
		case "different", "missing", "target_only":
			r.State = "different"
		case "unknown":
			if r.State != "different" {
				r.State = "partial"
			}
		}
	}
	srcRoles := make(map[string]*RoleAttributes, len(source.Roles))
	dstRoles := make(map[string]*RoleAttributes, len(target.Roles))
	for _, v := range target.Roles {
		dstRoles[v.Name] = v.Attributes
	}
	for _, v := range source.Roles {
		srcRoles[v.Name] = v.Attributes
		state := "unknown"
		if d, ok := dstRoles[v.Name]; v.Attributes != nil && ok {
			switch {
			case d == nil:
				state = "missing"
			case *d != *v.Attributes:
				state = "different"
			default:
				state = "match"
			}
		}
		add(ClusterComparisonEntry{Kind: "role", Name: v.Name, State: state})
	}
	grantKey := func(g ClusterMembership) [3]string { return [3]string{g.Member, g.Role, g.Grantor} }
	srcGrants := make(map[[3]string]bool, len(source.Memberships))
	dstGrants := make(map[[3]string]ClusterMembership, len(target.Memberships))
	for _, g := range target.Memberships {
		dstGrants[grantKey(g)] = g
	}
	for _, g := range source.Memberships {
		key := grantKey(g)
		srcGrants[key] = true
		d, ok := dstGrants[key]
		state := "unknown"
		if ok {
			switch {
			case g.Admin != d.Admin || (g.Inherit != nil && d.Inherit != nil && *g.Inherit != *d.Inherit) || (g.Set != nil && d.Set != nil && *g.Set != *d.Set):
				state = "different"
			case g.Inherit != nil && d.Inherit != nil && g.Set != nil && d.Set != nil:
				state = "match"
			}
		} else if _, scoped := dstRoles[g.Member]; scoped {
			state = "missing"
		}
		add(ClusterComparisonEntry{Kind: "membership", Name: g.Member, Role: g.Role, Grantor: g.Grantor, State: state})
	}
	for _, g := range target.Memberships {
		// Only compare extra direct grants of observed source roles.
		// Independently selected destination-only roles are not deviations.
		if srcRoles[g.Member] != nil && !srcGrants[grantKey(g)] {
			add(ClusterComparisonEntry{Kind: "membership", Name: g.Member, Role: g.Role, Grantor: g.Grantor, State: "target_only"})
		}
	}
	dstSpaces := make(map[string]ClusterSpace, len(target.Tablespaces))
	for _, v := range target.Tablespaces {
		dstSpaces[v.Name] = v
	}
	for _, v := range source.Tablespaces {
		state := "unknown"
		if d, ok := dstSpaces[v.Name]; v.Present && ok {
			switch {
			case !d.Present:
				state = "missing"
			case v.Owner == nil || d.Owner == nil: // unknown, not a mismatch
			case *v.Owner != *d.Owner:
				state = "different"
			default:
				state = "match"
			}
		}
		add(ClusterComparisonEntry{Kind: "tablespace_owner", Name: v.Name, State: state})
	}
	if len(r.Entries) == 0 {
		r.State = "unknown"
	}
	return r
}
