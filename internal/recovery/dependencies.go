package recovery

import "strings"

// DependencyInventory records observations, not an authorization to
// provision PostgreSQL roles, install extensions or activate a writer.
// Authentication material and cluster configuration are still external;
// a successful catalog observation is not a complete dependency closure.
type DependencyInventory struct {
	Connection         DatabaseConnection      `json:"connection"`
	NativeProfile      *NativeProfileReference `json:"native_profile,omitempty"`
	Catalog            *DatabaseCatalog        `json:"catalog,omitempty"`
	CatalogUnavailable *InventoryFailure       `json:"catalog_unavailable,omitempty"`
	Cluster            *ClusterObservation     `json:"cluster,omitempty"`
}

// DatabaseConnection describes the actual connected snapshot exporter.
// Neither a raw DSN nor a resolved password is copied to this inventory.
type DatabaseConnection struct {
	Network         string `json:"network"`
	Endpoint        string `json:"endpoint"`
	Login           string `json:"login"`
	EffectiveRole   string `json:"effective_role"`
	SourceSSLPolicy string `json:"source_ssl_policy"`
	ServerName      string `json:"server_name,omitempty"`
	ChannelBinding  string `json:"channel_binding,omitempty"`
}

// NativeProfileReference identifies an explicitly selected native client
// service file. Its contents, environment, and other authentication/trust
// material are not captured here; the declaration is not a claim about
// which credential the native client actually used.
type NativeProfileReference struct {
	Service     string `json:"service"`
	ServiceFile string `json:"service_file"`
}

// DatabaseProperties are observed database settings, not a portability or
// locale-equivalence guarantee. Empty optional locale fields remain unknown.
type DatabaseProperties struct {
	Owner             string `json:"owner"`
	Encoding          string `json:"encoding"`
	Collation         string `json:"collation"`
	CType             string `json:"ctype"`
	LocaleProvider    string `json:"locale_provider,omitempty"`
	Locale            string `json:"locale,omitempty"`
	CollationVersion  string `json:"collation_version,omitempty"`
	DefaultTablespace string `json:"default_tablespace"`
}

type DatabaseCatalog struct {
	DatabaseProperties
	ReferencedRoles []string                 `json:"referenced_roles"`
	Tablespaces     []string                 `json:"tablespaces"`
	Extensions      []ExtensionReference     `json:"extensions"`
	ForeignServers  []ForeignServerReference `json:"foreign_servers"`
}

type ExtensionReference struct {
	Name    string `json:"name"`
	Schema  string `json:"schema"`
	Version string `json:"version"`
}

type ForeignServerReference struct {
	Name    string `json:"name"`
	Wrapper string `json:"wrapper"`
}

// Only safe diagnostic fields, not arbitrary native/SQL error text, are
// retained if observing the optional catalog fails.
type InventoryFailure struct {
	Class    string `json:"class"`
	SQLState string `json:"sqlstate,omitempty"`
}

func validNames(names []string) bool {
	if names == nil {
		return false
	}
	for i, name := range names {
		if name == "" || (i > 0 && strings.Compare(names[i-1], name) >= 0) {
			return false
		}
	}
	return true
}

func hasName(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

func validateDependencies(d *DependencyInventory) error {
	if d == nil {
		return invalid("dependencies", "recovery dependency inventory is missing")
	}
	c := d.Connection
	if (c.Network != "unix" && c.Network != "tcp") || c.Endpoint == "" || c.Login == "" || c.EffectiveRole == "" {
		return invalid("dependencies", "incomplete source connection identity")
	}
	switch c.SourceSSLPolicy {
	case "disable", "require", "verify-ca", "verify-full":
	default:
		return invalid("dependencies", "invalid source connection TLS observation")
	}
	if d.NativeProfile != nil && (d.NativeProfile.Service == "" || d.NativeProfile.ServiceFile == "") {
		return invalid("dependencies", "incomplete native service reference")
	}
	if (d.Catalog == nil) == (d.CatalogUnavailable == nil) {
		return invalid("dependencies", "catalog observation must distinguish observed from unavailable")
	}
	if d.CatalogUnavailable != nil {
		if d.CatalogUnavailable.Class == "" || d.Cluster != nil {
			return invalid("dependencies", "inconsistent unavailable catalog observation")
		}
		return nil
	}
	cat := d.Catalog
	if cat.Owner == "" || cat.Encoding == "" ||
		!validNames(cat.ReferencedRoles) || !validNames(cat.Tablespaces) ||
		!hasName(cat.ReferencedRoles, cat.Owner) || !hasName(cat.ReferencedRoles, c.Login) ||
		!hasName(cat.ReferencedRoles, c.EffectiveRole) || !hasName(cat.Tablespaces, cat.DefaultTablespace) ||
		cat.Extensions == nil || cat.ForeignServers == nil {
		return invalid("dependencies", "incomplete observed database catalog")
	}
	var previous string
	for _, ext := range cat.Extensions {
		if ext.Name == "" || ext.Name <= previous || ext.Schema == "" {
			return invalid("dependencies", "invalid observed extension reference")
		}
		previous = ext.Name
	}
	previous = ""
	for _, server := range cat.ForeignServers {
		if server.Name == "" || server.Name <= previous || server.Wrapper == "" {
			return invalid("dependencies", "invalid observed foreign server reference")
		}
		previous = server.Name
	}
	return validateCluster(d.Catalog, d.Cluster)
}
