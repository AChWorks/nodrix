package recovery

// ClusterObservation separates explicit catalog rows in the source or destination
// read-only snapshot from native privilege evaluations. PostgreSQL
// internal catalog/ACL access is not bound to that transaction snapshot:
// concurrent role or tablespace changes can produce different generations.
// Missing, partial and unavailable observations grant no restore authority.
type ClusterObservation struct {
	State          string              `json:"state"`
	CatalogBasis   string              `json:"catalog_basis,omitempty"`
	PrivilegeBasis string              `json:"privilege_basis,omitempty"`
	Roles          []ClusterRole       `json:"roles"`
	Memberships    []ClusterMembership `json:"memberships"`
	Tablespaces    []ClusterSpace      `json:"tablespaces"`
	Unavailable    *InventoryFailure   `json:"unavailable,omitempty"`
}

type ClusterRole struct {
	Name       string          `json:"name"`
	Requested  bool            `json:"requested"`
	Attributes *RoleAttributes `json:"attributes,omitempty"` // nil: requested role absent
}

type RoleAttributes struct {
	Login       bool `json:"login"`
	Inherit     bool `json:"inherit"`
	Superuser   bool `json:"superuser"`
	CreateRole  bool `json:"create_role"`
	CreateDB    bool `json:"create_db"`
	Replication bool `json:"replication"`
	BypassRLS   bool `json:"bypass_rls"`
}

// Each row is a direct grant; ancestor roles are traversed, but unrelated
// members of a selected role are not enumerated. Pre-16 PostgreSQL does
// not have per-grant inherit/set options; null preserves that distinction.
type ClusterMembership struct {
	Member  string `json:"member"`
	Role    string `json:"role"`
	Grantor string `json:"grantor"`
	Admin   bool   `json:"admin"`
	Inherit *bool  `json:"inherit,omitempty"`
	Set     *bool  `json:"set,omitempty"`
}

type ClusterSpace struct {
	Name    string  `json:"name"`
	Present bool    `json:"present"` // presence in explicit catalog snapshot
	Owner   *string `json:"owner,omitempty"`
	// Native evaluations can be nil even when Present is true. Do not
	// conflate an unavailable evaluation with an observed false.
	LoginCreate *bool `json:"login_create"`
	RoleCreate  *bool `json:"effective_role_create"`
}

// Validate only structural evidence, not actual privileges, completeness
// or equivalence. Missing observations must survive backup/inspection.
func validateCluster(c *DatabaseCatalog, o *ClusterObservation) error {
	if o == nil {
		return nil // V2/V3 have no source cluster evidence.
	}
	bad := func() error { return invalid("cluster", "inconsistent source cluster observation") }
	if o.State == "unavailable" {
		if o.Unavailable == nil || o.Unavailable.Class == "" || o.CatalogBasis != "" || o.PrivilegeBasis != "" || o.Roles != nil || o.Memberships != nil || o.Tablespaces != nil {
			return bad()
		}
		return nil
	}
	if (o.State != "observed" && o.State != "partial") || o.Unavailable != nil ||
		o.CatalogBasis != "repeatable_read_snapshot" || o.PrivilegeBasis != "native_evaluation_not_snapshot_bound" ||
		o.Roles == nil || o.Memberships == nil || o.Tablespaces == nil {
		return bad()
	}
	roots := make(map[string]bool, len(c.ReferencedRoles))
	for _, name := range c.ReferencedRoles {
		roots[name] = true
	}
	roles := make(map[string]*RoleAttributes, len(o.Roles))
	var reachable []string
	for _, role := range o.Roles {
		_, duplicate := roles[role.Name]
		if role.Name == "" || duplicate || role.Requested != roots[role.Name] || (!role.Requested && role.Attributes == nil) {
			return bad()
		}
		roles[role.Name] = role.Attributes
		if role.Requested {
			reachable = append(reachable, role.Name)
		}
		delete(roots, role.Name)
	}
	if len(roots) != 0 {
		return bad()
	}
	grants := make(map[[3]string]bool, len(o.Memberships))
	parents := make(map[string][]string)
	for _, grant := range o.Memberships {
		key := [3]string{grant.Member, grant.Role, grant.Grantor}
		if grants[key] || roles[grant.Member] == nil || roles[grant.Role] == nil || grant.Grantor == "" || (grant.Inherit == nil) != (grant.Set == nil) {
			return bad()
		}
		grants[key] = true
		parents[grant.Member] = append(parents[grant.Member], grant.Role)
	}
	// Every non-root row must actually belong to the archived ancestor
	// graph. A disconnected role is not evidence of scoped ancestry.
	// This verifies internal structure, not completeness or authenticity.
	seen := make(map[string]bool, len(roles))
	for len(reachable) > 0 {
		name := reachable[len(reachable)-1]
		reachable = reachable[:len(reachable)-1]
		if seen[name] {
			continue
		}
		seen[name] = true
		reachable = append(reachable, parents[name]...)
	}
	if len(seen) != len(roles) {
		return bad()
	}
	spaces := make(map[string]bool, len(c.Tablespaces))
	for _, name := range c.Tablespaces {
		spaces[name] = true
	}
	partial := false
	for _, space := range o.Tablespaces {
		if !spaces[space.Name] || (!space.Present && (space.Owner != nil || space.LoginCreate != nil || space.RoleCreate != nil)) {
			return bad()
		}
		delete(spaces, space.Name)
		partial = partial || (space.Present && (space.Owner == nil || space.LoginCreate == nil || space.RoleCreate == nil))
	}
	if len(spaces) != 0 || partial != (o.State == "partial") {
		return bad()
	}
	return nil
}
