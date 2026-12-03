package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5/pgxpool"
)

// All destination inputs are chosen independently by the trusted local
// caller. In particular, an empty DSN is an explicit choice of this
// process's environment/defaults, not permission to parse an archived DSN.
// This internal interface is not suitable for untrusted RPC/form input.
type recoveryReconciliationInput struct {
	Binding         *controllerRestoreBinding
	ObserveDatabase bool
	DaemonUID       *uint32
	Trust           *recoveryTrustInput
	// Optional coherent destination material already loaded by the caller.
	// Never serialize this private material in the reconciliation report.
	SelectedMaterial *recovery.Material
	Native           *controller.RestoreNativeProfile
	Cluster          *controller.RestoreClusterSelection
}

type recoveryTrustInput struct {
	// Actual roots intended for verifying the Controller on the Agent
	// side, not the archived Controller's client-CA pool.
	ServerRoots *x509.CertPool
	ServerName  string
	// Optional representative Agent public chain, leaf first. Neither
	// private keys nor a live endpoint are needed for offline checks.
	ClientChain [][]byte
}

type recoveryFinding struct {
	Scope    string `json:"scope"`
	State    string `json:"state"`
	Action   string `json:"action"`
	Stage    string `json:"stage,omitempty"`
	Class    string `json:"class,omitempty"`
	SQLState string `json:"sqlstate,omitempty"`
}

type recoveryReferenceCount struct {
	Scope string `json:"scope"`
	Count int    `json:"count"`
}

// No raw connection strings, private V3 reference locators, private material,
// user-selected trust inputs, or external error text enter this report.
// Existing manifest identity/catalog observations are reused. Every check
// is advisory; even a fully observed report grants no restore authority.
type recoveryReconciliation struct {
	Source                recovery.Manifest                    `json:"source"`
	SourceConnectionInput string                               `json:"source_connection_input"`
	ManagementTLSInput    string                               `json:"management_tls_input"`
	ReferenceState        string                               `json:"reference_state"`
	ReferenceCounts       []recoveryReferenceCount             `json:"reference_counts,omitempty"`
	ObservedAt            time.Time                            `json:"observed_at"`
	SourceCatalogState    string                               `json:"source_catalog_state"`
	Target                *controller.RestoreTarget            `json:"target,omitempty"`
	Properties            []controller.RestoreProperty         `json:"properties,omitempty"`
	Native                *controller.RestoreNativeObservation `json:"native,omitempty"`
	Cluster               *recovery.ClusterObservation         `json:"cluster,omitempty"`
	ClusterComparison     recovery.ClusterComparison           `json:"cluster_comparison"`
	Findings              []recoveryFinding                    `json:"findings"`
}

func (r *recoveryReconciliation) finding(scope, state, action string, err error) {
	f := recoveryFinding{Scope: scope, State: state, Action: action}
	if err != nil {
		d := diagnostic.Describe(err)
		f.Stage, f.Class, f.SQLState = d.Stage, d.Class, d.SQLState
	}
	r.Findings = append(r.Findings, f)
}

func (r *recoveryReconciliation) references(refs []recovery.ExternalReference) {
	if refs == nil {
		r.ReferenceState = "not_declared_in_archive"
		return
	}
	r.ReferenceState = "declared_unverified"
	scopes := []string{
		recovery.ReferenceDatabaseConnection, recovery.ReferenceNativeClient,
		recovery.ReferenceDatabaseCluster, recovery.ReferenceAgentTrust,
		recovery.ReferenceCASigning, recovery.ReferenceDeployment,
		recovery.ReferenceAgentLocalState, recovery.ReferenceProvider,
	}
	counts := make(map[string]int, len(scopes))
	for _, scope := range scopes {
		counts[scope] = 0
	}
	other := 0
	for _, ref := range refs {
		if _, known := counts[ref.Scope]; known {
			counts[ref.Scope]++
		} else {
			// Unknown scope names and locator text may be sensitive.
			other++
		}
	}
	for _, scope := range scopes {
		r.ReferenceCounts = append(r.ReferenceCounts, recoveryReferenceCount{Scope: scope, Count: counts[scope]})
	}
	if other > 0 {
		r.ReferenceCounts = append(r.ReferenceCounts, recoveryReferenceCount{Scope: "other", Count: other})
	}
}

// Verify once, before any destination access. Source configuration is
// decoded by the startup schema but never passed to pgx, loaded as TLS
// paths, or used to select a filesystem/network destination.
func previewControllerRecovery(ctx context.Context, archive string, in recoveryReconciliationInput) (recoveryReconciliation, error) {
	m, material, err := recovery.InspectMaterial(ctx, archive)
	if err != nil {
		return recoveryReconciliation{}, err
	}
	return previewControllerRecoveryMaterial(ctx, m, material, in)
}

// Reuse the already verified archive/material in an operator plan.
func previewControllerRecoveryMaterial(ctx context.Context, m recovery.Manifest, material recovery.Material, in recoveryReconciliationInput) (recoveryReconciliation, error) {
	source, err := decodeControllerRuntimeConfig(material.Config)
	if err != nil {
		return recoveryReconciliation{Source: m}, diagnostic.Wrap("recovery.reconcile.source_config", err)
	}
	r := recoveryReconciliation{Source: m, ObservedAt: time.Now().UTC(), ClusterComparison: recovery.CompareCluster(m.Snapshot.Dependencies, nil)}
	if source.DSN == "" {
		r.SourceConnectionInput = "environment_or_defaults"
	} else {
		r.SourceConnectionInput = "private_archived_dsn"
	}
	r.references(material.References)
	switch {
	case m.Snapshot.Dependencies == nil:
		r.SourceCatalogState = "legacy_unobserved"
	case m.Snapshot.Dependencies.Catalog == nil:
		r.SourceCatalogState = "unavailable"
	default:
		r.SourceCatalogState = "observed"
	}
	if in.Binding != nil && in.ObserveDatabase {
		// Use the same pool parser and environment semantics as startup,
		// but only connect a single read-only preview session, not a Store.
		cfg, err := pgxpool.ParseConfig(in.Binding.DSN)
		if err != nil {
			r.finding("database_connection", "failed", "Resolve the independently selected destination connection configuration, credentials and trust files.", diagnostic.Wrap("recovery.reconcile.parse_target", err))
		} else {
			preview, err := controller.PreviewVerifiedRecoveryTarget(ctx, m, cfg.ConnConfig, in.Native, in.Cluster)
			r.Target, r.Properties, r.Native, r.Cluster, r.ClusterComparison = preview.Target, preview.Properties, preview.Native, preview.Cluster, preview.ClusterComparison
			if r.Target == nil {
				r.finding("database_connection", "failed", "Resolve target authentication, TLS, reachability or catalog access using the reported failure stage.", err)
			} else {
				r.finding("database_connection", "observed", "Authenticated read-only target snapshot observed; verify actual restore privileges, independent writer and native-client compatibility separately.", nil)
				if deps := m.Snapshot.Dependencies; deps != nil {
					a, b := deps.Connection, r.Target.Connection
					if a.Network != b.Network || a.SourceSSLPolicy != b.SourceSSLPolicy || a.ChannelBinding != b.ChannelBinding {
						r.finding("database_transport", "different", "Reconcile the source and observed destination transport/TLS and channel-binding settings; choose destination policy explicitly.", nil)
					} else {
						r.finding("database_transport", "observed", "Transport observations match; this is not a proof of identical authentication mechanism or trust roots.", nil)
					}
				} else {
					r.finding("database_transport", "unresolved", "Legacy source has no connected transport inventory; qualify the chosen destination policy.", nil)
				}
			}
		}
	} else {
		r.finding("database_connection", "unresolved", "Select trusted destination connection settings and request read-only target observation; recover referenced credentials and trust independently.", nil)
	}
	if err := ctx.Err(); err != nil {
		return r, diagnostic.Wrap("recovery.reconcile", err)
	}
	if r.Target == nil {
		r.finding("database_transport", "unresolved", "Observe the independently selected destination connection before comparing transport and TLS policy.", nil)
	}
	r.catalogFindings()
	r.deploymentFindings(in)
	r.selectedTrustFindings(material, in)
	// These obligations cannot be inferred from a DSN, a readable
	// reference, or a successful certificate verification.
	switch {
	case r.Native == nil:
		r.finding("native_database_client", "unresolved", "Recover independently selected native client/service and authentication material; request native connection observation and qualify pg_restore separately.", nil)
	case r.Native.State == "observed":
		r.finding("native_database_client", "observed", "A separate read-only native client session reproduced observed destination identity; actual pg_restore compatibility and privileges remain unproven.", nil)
	default:
		r.finding("native_database_client", "failed", "Resolve the native-client executable, authentication, trust or transport failure at the reported native stage.", nil)
	}
	r.clusterFindings()
	switch r.ClusterComparison.State {
	case "different":
		r.finding("database_cluster_comparison", "reconciliation_required", "Compare the archived scoped role attributes, direct grants and tablespace owners with the named destination observations. Resolve missing/different/extra evidence using independently chosen requirements; no automatic cluster mutation.", nil)
	case "observed_match":
		r.finding("database_cluster_comparison", "observed", "Compared scoped catalog fields match. This does not establish equivalent permissions, dependency closure or restore authority.", nil)
	default:
		r.finding("database_cluster_comparison", "unresolved", "Some source or destination catalog evidence is unknown or unavailable. Recover independently selected requirements and compare them before choosing a migration plan.", nil)
	}
	r.finding("database_cluster", "unresolved", "Reconcile independently accepted role definitions/memberships, destination tablespace locations, extensions, foreign dependencies and actual restore privileges; observed catalog attributes are not dependency closure.", nil)
	r.finding("ca_signing", "unresolved", "Recover or explicitly replace the external CA signing/renewal material; archived client CA certificates are not signing authority.", nil)
	r.finding("provider_credentials", "unresolved", "Review external provider associations and recover any required protected credentials without contacting providers.", nil)
	r.finding("agent_local_state", "unresolved", "Reconcile Agent journals, receipts, spools and unreachable nodes separately.", nil)
	r.finding("writer_authority", "unresolved", "Reconcile old writer revocation, epoch/fences, deployment identity and rollback before restore or activation.", nil)
	return r, nil
}

func (r *recoveryReconciliation) catalogFindings() {
	if r.SourceCatalogState != "observed" || r.Target == nil {
		r.finding("database_catalog", "unresolved", "Recover unavailable or legacy source dependencies and inspect the independently selected target.", nil)
	} else {
		different := false
		for _, role := range r.Target.Roles {
			different = different || !role.Present
		}
		for _, space := range r.Target.Tablespaces {
			different = different || !space.Present
		}
		// An installed exact version in the wrong schema is not a match.
		schemas := make(map[string]string)
		for _, ext := range r.Source.Snapshot.Dependencies.Catalog.Extensions {
			schemas[ext.Name] = ext.Schema
		}
		for _, ext := range r.Target.Extensions {
			different = different || !ext.ExactVersionAvailable || (ext.InstalledVersion != nil && (*ext.InstalledVersion != ext.SourceVersion || ext.InstalledSchema == nil || *ext.InstalledSchema != schemas[ext.Name])) ||
				(ext.InstalledVersion == nil && (ext.DefaultVersion == nil || *ext.DefaultVersion != ext.SourceVersion))
		}
		for _, p := range r.Properties {
			different = different || p.State == "different" || p.State == "unknown"
		}
		if different {
			r.finding("database_catalog", "reconciliation_required", "Review per-role, tablespace, extension and database-property observations; resolve missing/different/unknown dependencies before selecting a restore plan.", nil)
		} else {
			r.finding("database_catalog", "observed", "Observed names and compared properties match; privileges, dependency closure and restore compatibility remain unproven.", nil)
		}
	}
	switch {
	case r.Target == nil:
		r.finding("database_occupancy", "unresolved", "Inspect the selected target; existing objects and writer identity are unknown.", nil)
	case r.Target.NonSystemRelations != 0 || r.Target.ControllerIdentityRelation:
		r.finding("database_occupancy", "reconciliation_required", "Preserve existing database objects; select an authorized independent restore target or explicit migration plan.", nil)
	default:
		r.finding("database_occupancy", "observed_no_relations", "No counted non-system relations; verify other objects, concurrent writers and restore target ownership separately.", nil)
	}
}

func (r *recoveryReconciliation) clusterFindings() {
	if r.Cluster == nil {
		r.finding("database_cluster_observation", "unresolved", "Observe the independently selected cluster roles, memberships and tablespaces.", nil)
		return
	}
	if r.Cluster.State != "observed" && r.Cluster.State != "partial" {
		r.finding("database_cluster_observation", "unavailable", "Reconcile unavailable or incomplete membership/catalog evidence or establish equivalent trusted dependency evidence; no additional privilege is required by this advisory observation.", nil)
		if d := r.Cluster.Unavailable; d != nil {
			r.Findings[len(r.Findings)-1].Class, r.Findings[len(r.Findings)-1].SQLState = d.Class, d.SQLState
		}
		return
	}
	if r.Cluster.State == "partial" {
		r.finding("database_cluster_observation", "partial", "Catalog snapshot retained, but some observed tablespace ownership or native privilege evidence is unavailable. Review missing dependencies and re-observe affected privileges; native ACL evaluation is not snapshot-bound.", nil)
		return
	}
	for _, role := range r.Cluster.Roles {
		if role.Attributes == nil {
			r.finding("database_cluster_observation", "reconciliation_required", "A requested role is absent; reconcile selected roles and grant relationships before choosing a restore plan.", nil)
			return
		}
	}
	for _, space := range r.Cluster.Tablespaces {
		if !space.Present {
			r.finding("database_cluster_observation", "reconciliation_required", "A requested tablespace is absent; reconcile its intended location and privileges.", nil)
			return
		}
	}
	r.finding("database_cluster_observation", "observed", "Scoped catalog snapshot and separate native tablespace CREATE evaluations are available. Concurrent changes may make their generations differ; compare independently recovered requirements and verify actual object privileges and rollback separately.", nil)
}

func (r *recoveryReconciliation) deploymentFindings(in recoveryReconciliationInput) {
	if in.Binding == nil {
		r.finding("deployment", "unresolved", "Choose independent destination listener, Unix socket, local owner mapping and service identity.", nil)
		return
	}
	// Parse syntax only. Do not resolve hostnames or bind a TCP port.
	if in.Binding.Listen == "" {
		r.finding("tcp_listener", "implicit", "Empty listener permits an OS-selected port; confirm the intended reachable endpoint before activation.", nil)
	} else if _, _, err := net.SplitHostPort(in.Binding.Listen); err != nil {
		r.finding("tcp_listener", "unresolved", "Check the destination listen address; validate it with the real deployment environment.", diagnostic.Wrap("recovery.reconcile.listen", err))
	} else {
		r.finding("tcp_listener", "syntax_observed", "Validate address/port availability, service ownership and intended exposure in the destination environment before activation.", nil)
	}
	if in.DaemonUID == nil {
		r.finding("unix_socket", "unresolved", "Specify the destination daemon UID and inspect its independently selected socket path.", nil)
	} else {
		state, err := localapi.InspectSocketPath(in.Binding.Socket, *in.DaemonUID)
		switch {
		case errors.Is(err, os.ErrNotExist):
			// InspectSocketPath reports an absent socket separately when its
			// parent exists. A missing parent is a deployment preparation
			// observation, not proof of incorrect socket permissions.
			r.finding("unix_socket", "parent_absent", "Socket parent is absent; prepare it with the selected service manager or operator, then verify ownership and permissions before activation.", diagnostic.Wrap("recovery.reconcile.socket", err))
		case err != nil:
			r.finding("unix_socket", "failed", "Check the destination socket path, parent, ownership and permissions under the intended daemon identity.", diagnostic.Wrap("recovery.reconcile.socket", err))
		case state == localapi.SocketForeign:
			r.finding("unix_socket", string(state), "Preserve the foreign path; choose or prepare an independently authorized destination.", nil)
		case state == localapi.SocketOwned:
			r.finding("unix_socket", string(state), "An owned socket exists; establish service identity and whether it is active before any authorized replacement.", nil)
		default:
			r.finding("unix_socket", string(state), "Path absent at observation; revalidate under actual service identity and sandbox before activation.", nil)
		}
	}
	r.finding("local_owners", "declared_unverified", "Reconcile explicit destination owner UIDs and root access with the actual service account and socket ACL.", nil)
}

func verifyRecoveryChain(chain [][]byte, roots *x509.CertPool, name string, usage x509.ExtKeyUsage, now time.Time) error {
	if roots == nil || len(chain) == 0 {
		return errors.New("explicit roots and certificate chain required")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	intermediates := x509.NewCertPool()
	for _, raw := range chain[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		intermediates.AddCert(cert)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, DNSName: name,
		CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage},
	})
	return err
}

// Selected replacement paths are trusted destination inputs, never
// archived paths. Preserve source material even when replacement loading
// fails; never silently fall back to the historical keypair or client CA.
func (r *recoveryReconciliation) selectedTrustFindings(material recovery.Material, in recoveryReconciliationInput) {
	r.ManagementTLSInput = "archived_material"
	if in.SelectedMaterial != nil {
		r.ManagementTLSInput = "explicit_destination_material"
		material.Certificate = in.SelectedMaterial.Certificate
		material.PrivateKey = in.SelectedMaterial.PrivateKey
		material.ClientCA = in.SelectedMaterial.ClientCA
	} else if in.Binding != nil && in.Binding.TLS != nil {
		r.ManagementTLSInput = "explicit_destination_material"
		loaded, err := loadTLS(*in.Binding.TLS, true)
		if err != nil {
			r.finding("management_tls_material", "failed", "Recover or correct independently selected destination certificate, key and client CA files; no archived fallback was used.", diagnostic.Wrap("recovery.reconcile.load_destination_tls", err))
			r.finding("management_server_tls", "unresolved", "Load the selected destination TLS material before checking the server chain and name.", nil)
			r.finding("management_client_tls", "unresolved", "Load the selected destination client CA before checking representative Agent trust.", nil)
			return
		}
		material.Certificate, material.PrivateKey, material.ClientCA = loaded.certificate, loaded.privateKey, loaded.ca
	}
	r.finding("management_tls_material", "observed", "Selected certificate/key pair and client CA are structurally usable; verify trust, validity and deployment access separately.", nil)
	r.trustFindings(material, in.Trust)
}

func (r *recoveryReconciliation) trustFindings(material recovery.Material, trust *recoveryTrustInput) {
	if trust == nil || trust.ServerRoots == nil || trust.ServerName == "" {
		r.finding("management_server_tls", "unresolved", "Supply the intended destination server name and independently selected Agent trust roots; do not assume the selected Controller client CA is the Agent trust root.", nil)
	} else {
		pair, err := tls.X509KeyPair(material.Certificate, material.PrivateKey)
		if err == nil {
			err = verifyRecoveryChain(pair.Certificate, trust.ServerRoots, trust.ServerName, x509.ExtKeyUsageServerAuth, r.ObservedAt)
		}
		if err != nil {
			r.finding("management_server_tls", "failed", "Reconcile the selected server keypair/chain with the destination name, validity and Agent trust, or explicitly choose replacement TLS material.", diagnostic.Wrap("recovery.reconcile.server_tls", err))
		} else {
			r.finding("management_server_tls", "offline_verified", "Selected server chain verifies for the intended name and supplied Agent roots; live endpoint, key custody and fleet trust remain unproven.", nil)
		}
	}
	if trust == nil || len(trust.ClientChain) == 0 {
		r.finding("management_client_tls", "unresolved", "Supply representative Agent public certificate chain(s) and reconcile node registration, revocation and client trust.", nil)
		return
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(material.ClientCA) // archive verifier already validates the CA bundle
	err := verifyRecoveryChain(trust.ClientChain, pool, "", x509.ExtKeyUsageClientAuth, r.ObservedAt)
	if err != nil {
		r.finding("management_client_tls", "failed", "Reconcile representative Agent client chain with restored client trust and validity before deployment.", diagnostic.Wrap("recovery.reconcile.client_tls", err))
	} else {
		r.finding("management_client_tls", "offline_verified", "Representative Agent client chain verifies against selected client CA; enrollment, revocation, key possession and other Agents remain unqualified.", nil)
	}
}
