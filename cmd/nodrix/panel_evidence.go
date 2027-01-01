package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// These tables project only the deliberately redacted native report fields.
// They never serialize the plan, archived config, native profile or trust keys.
type panelEvidenceSection struct {
	Title   string
	Headers []string
	Rows    [][]string
}

func panelReportSections(lang string, r *recoveryReconciliation) []panelEvidenceSection {
	if r == nil {
		return nil
	}
	t := func(key string) string { return panelText(lang, key) }
	date := func(v time.Time) string {
		if v.IsZero() {
			return t("unknown")
		}
		return v.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	value := func(s string) string {
		if s == "" {
			return t("unknown")
		}
		return s
	}
	boolean := func(v bool) string {
		if v {
			return t("yes")
		}
		return t("no")
	}
	optionalBool := func(v *bool) string {
		if v == nil {
			return t("unknown")
		}
		return boolean(*v)
	}
	optionalString := func(v *string) string {
		if v == nil {
			return t("unknown")
		}
		return value(*v)
	}
	var out []panelEvidenceSection
	add := func(title string, headers []string, rows ...[]string) {
		out = append(out, panelEvidenceSection{t(title), headers, rows})
	}
	pair := []string{t("property"), t("value")}
	comparison := []string{t("property"), t("source"), t("target"), t("state")}
	src := r.Source.Snapshot
	add("source_identity", pair,
		[]string{t("database"), value(src.Database)},
		[]string{t("source_epoch"), value(src.Epoch)},
		[]string{t("scope"), panelHistoryScope(lang, r.Source.DatabaseScope)},
		[]string{t("source_version"), fmt.Sprintf("%d / %d", r.Source.Version, src.SchemaVersion)},
		[]string{"PostgreSQL", strconv.Itoa(src.PostgreSQLVersion)},
		[]string{t("snapshot_at"), date(src.StartedAt)},
		[]string{t("source_catalog"), t(r.SourceCatalogState)},
		[]string{t("reference_state"), t(r.ReferenceState)}, []string{t("source_connection_input"), t(r.SourceConnectionInput)}, []string{t("management_tls_material"), t(r.ManagementTLSInput)})
	if len(r.ReferenceCounts) > 0 {
		var rows [][]string
		for _, ref := range r.ReferenceCounts {
			rows = append(rows, []string{t(ref.Scope), strconv.Itoa(ref.Count)})
		}
		add("reference_counts", []string{t("category"), t("count_label")}, rows...)
	}
	if r.Target == nil {
		add("target_identity", pair, []string{t("state"), t("unobserved")})
	} else {
		d := r.Target
		add("target_identity", pair,
			[]string{t("database"), value(d.Database)},
			[]string{"OID", strconv.FormatUint(uint64(d.DatabaseOID), 10)},
			[]string{"PostgreSQL", strconv.Itoa(d.PostgreSQLVersion)},
			[]string{t("target_relations"), strconv.FormatInt(d.NonSystemRelations, 10)},
			[]string{t("identity_relation"), boolean(d.ControllerIdentityRelation)},
			[]string{t("observed_at"), date(d.ObservedAt)})
	}
	// Show both independent connection observations, never raw connection strings.
	connection := func(c recovery.DatabaseConnection) []string {
		return []string{c.Network, c.Endpoint, c.Login, c.EffectiveRole, c.SourceSSLPolicy, c.ServerName, c.ChannelBinding}
	}
	keys := []string{"network", "endpoint", "login_role", "effective_role", "ssl_policy", "server_name", "channel_binding"}
	a, b := make([]string, len(keys)), make([]string, len(keys))
	if src.Dependencies != nil {
		a = connection(src.Dependencies.Connection)
	}
	if r.Target != nil {
		b = connection(r.Target.Connection)
	}
	var transport [][]string
	for i, key := range keys {
		state := "unknown"
		if a[i] != "" && b[i] != "" {
			if a[i] == b[i] {
				state = "equal"
			} else {
				state = "different"
			}
		}
		transport = append(transport, []string{t(key), value(a[i]), value(b[i]), t(state)})
	}
	add("database_transport", comparison, transport...)
	properties := r.Properties
	if len(properties) == 0 {
		var a, b recovery.DatabaseProperties
		if src.Dependencies != nil && src.Dependencies.Catalog != nil {
			a = src.Dependencies.Catalog.DatabaseProperties
		}
		if r.Target != nil {
			b = r.Target.DatabaseProperties
		}
		if a != (recovery.DatabaseProperties{}) || b != (recovery.DatabaseProperties{}) {
			properties = []controller.RestoreProperty{{Name: "owner", Source: a.Owner, Target: b.Owner}, {Name: "encoding", Source: a.Encoding, Target: b.Encoding}, {Name: "collation", Source: a.Collation, Target: b.Collation}, {Name: "ctype", Source: a.CType, Target: b.CType}, {Name: "locale_provider", Source: a.LocaleProvider, Target: b.LocaleProvider}, {Name: "locale", Source: a.Locale, Target: b.Locale}, {Name: "collation_version", Source: a.CollationVersion, Target: b.CollationVersion}, {Name: "default_tablespace", Source: a.DefaultTablespace, Target: b.DefaultTablespace}}
		}
	}
	if src.Dependencies != nil && src.Dependencies.CatalogUnavailable != nil {
		f := src.Dependencies.CatalogUnavailable
		add("source_catalog", pair, []string{t("state"), t("unavailable")}, []string{t("class"), value(f.Class)}, []string{"SQLSTATE", value(f.SQLState)})
	}

	var props [][]string
	for _, x := range properties {
		state := x.State
		if state == "" {
			state = "unknown"
		}
		props = append(props, []string{t(x.Name), value(x.Source), value(x.Target), t(state)})
	}
	if len(props) > 0 {
		add("database_properties", comparison, props...)
	}
	var roles, spaces, extensions, foreign [][]string
	if r.Target != nil {
		for _, x := range r.Target.Roles {
			roles = append(roles, []string{x.Name, boolean(x.Present), optionalBool(x.CanLogin)})
		}
		for _, x := range r.Target.Tablespaces {
			spaces = append(spaces, []string{x.Name, boolean(x.Present)})
		}
		schemas := map[string]string{}
		if src.Dependencies != nil && src.Dependencies.Catalog != nil {
			for _, x := range src.Dependencies.Catalog.Extensions {
				schemas[x.Name] = x.Schema
			}
		}
		for _, x := range r.Target.Extensions {
			extensions = append(extensions, []string{x.Name, x.SourceVersion, value(schemas[x.Name]), boolean(x.ExactVersionAvailable), optionalString(x.InstalledVersion), optionalString(x.InstalledSchema), optionalString(x.DefaultVersion)})
		}
	} else if src.Dependencies != nil && src.Dependencies.Catalog != nil {
		c := src.Dependencies.Catalog
		for _, x := range c.ReferencedRoles {
			roles = append(roles, []string{x, t("unknown"), t("unknown")})
		}
		for _, x := range c.Tablespaces {
			spaces = append(spaces, []string{x, t("unknown")})
		}
		for _, x := range c.Extensions {
			extensions = append(extensions, []string{x.Name, x.Version, x.Schema, t("unknown"), t("unknown"), t("unknown"), t("unknown")})
		}
	}
	if src.Dependencies != nil && src.Dependencies.Catalog != nil {
		for _, x := range src.Dependencies.Catalog.ForeignServers {
			foreign = append(foreign, []string{x.Name, x.Wrapper})
		}
	}
	if len(roles) > 0 {
		add("roles", []string{t("name"), t("present"), t("can_login")}, roles...)
	}
	if len(spaces) > 0 {
		add("tablespaces", []string{t("name"), t("present")}, spaces...)
	}
	if len(extensions) > 0 {
		add("extensions", []string{t("name"), t("source_version_label"), t("source_schema"), t("exact_version_available"), t("installed_version"), t("installed_schema"), t("default_version")}, extensions...)
	}
	if len(foreign) > 0 {
		add("foreign_servers", []string{t("name"), t("wrapper")}, foreign...)
	}
	if r.Native == nil {
		add("native_database_client", pair, []string{t("state"), t("unobserved")})
	} else {
		n := r.Native
		code := t("unknown")
		if n.ExitCode != nil {
			code = strconv.Itoa(*n.ExitCode)
		}
		add("native_database_client", pair, []string{t("state"), t(n.State)}, []string{"TLS", optionalBool(n.TLS)}, []string{t("stage"), value(n.Stage)}, []string{t("class"), value(n.Class)}, []string{"SQLSTATE", value(n.SQLState)}, []string{t("exit_code"), code})
	}
	cc := r.ClusterComparison
	add("database_cluster_comparison", pair, []string{t("state"), t(cc.State)}, []string{t("source"), t(cc.SourceState)}, []string{t("target"), t(cc.TargetState)})
	var entries [][]string
	for _, x := range cc.Entries {
		entries = append(entries, []string{t(x.Kind), x.Name, value(x.Role), value(x.Grantor), t(x.State)})
	}
	if len(entries) > 0 {
		add("cluster_differences", []string{t("category"), t("name"), t("role"), t("grantor"), t("state")}, entries...)
	}
	cluster := func(title string, c *recovery.ClusterObservation) {
		if c == nil {
			add(title, pair, []string{t("state"), t("unobserved")})
			return
		}
		overview := [][]string{{t("state"), t(c.State)}, {t("catalog_basis"), value(c.CatalogBasis)}, {t("privilege_basis"), value(c.PrivilegeBasis)}}
		if c.Unavailable != nil {
			overview = append(overview, []string{t("class"), c.Unavailable.Class}, []string{"SQLSTATE", value(c.Unavailable.SQLState)})
		}
		add(title, pair, overview...)
		var rr, gg, ss [][]string
		for _, x := range c.Roles {
			attrs := t("missing")
			if v := x.Attributes; v != nil {
				attrs = fmt.Sprintf("LOGIN: %s · INHERIT: %s · SUPERUSER: %s · CREATEROLE: %s · CREATEDB: %s · REPLICATION: %s · BYPASSRLS: %s", boolean(v.Login), boolean(v.Inherit), boolean(v.Superuser), boolean(v.CreateRole), boolean(v.CreateDB), boolean(v.Replication), boolean(v.BypassRLS))
			}
			rr = append(rr, []string{x.Name, attrs})
		}
		for _, x := range c.Memberships {
			gg = append(gg, []string{x.Member, x.Role, value(x.Grantor), boolean(x.Admin), optionalBool(x.Inherit), optionalBool(x.Set)})
		}
		for _, x := range c.Tablespaces {
			ss = append(ss, []string{x.Name, boolean(x.Present), optionalString(x.Owner), optionalBool(x.LoginCreate), optionalBool(x.RoleCreate)})
		}
		if len(rr) > 0 {
			out = append(out, panelEvidenceSection{t(title) + " — " + t("roles"), []string{t("name"), t("attributes")}, rr})
		}
		if len(gg) > 0 {
			out = append(out, panelEvidenceSection{t(title) + " — " + t("memberships"), []string{t("name"), t("role"), t("grantor"), "ADMIN", "INHERIT", "SET"}, gg})
		}
		if len(ss) > 0 {
			out = append(out, panelEvidenceSection{t(title) + " — " + t("tablespaces"), []string{t("name"), t("present"), t("owner"), "LOGIN CREATE", "ROLE CREATE"}, ss})
		}
	}
	var sourceCluster *recovery.ClusterObservation
	if src.Dependencies != nil {
		sourceCluster = src.Dependencies.Cluster
	}
	cluster("source_cluster", sourceCluster)
	cluster("target_cluster", r.Cluster)
	return out
}
func panelHistoryScope(lang, scope string) string {
	switch recovery.BackupHistoryScope(scope) {
	case recovery.WithoutTelemetryHistory:
		return panelText(lang, "compact")
	case recovery.FullDatabase:
		return panelText(lang, "full")
	default:
		return panelText(lang, "unknown")
	}
}

type panelFailureView struct{ Label, Stage, Class, SQLState, Guidance string }

func panelBackupFailures(lang string, e controller.BackupEntry) []panelFailureView {
	var out []panelFailureView
	add := func(key string, f *controller.BackupFailure) {
		if f != nil {
			out = append(out, panelFailureView{panelText(lang, key), f.Stage, f.Class, f.SQLState, panelFailureGuidance(lang, f.Stage, f.Class)})
		}
	}
	if e.Completion != nil {
		add("execution_failure", e.Completion.Failure)
	}
	add("record_failure", e.RecordFailure)
	add("artifact_failure", e.ArtifactFailure)
	add("schedule_failure", e.ScheduleFailure)
	add("delivery_plan_failure", e.DeliveryPlanFailure)
	if e.ObservedCompletion != nil {
		add("observed_failure", e.ObservedCompletion.Failure)
	}
	return out
}
func panelFailureGuidance(lang, stage, class string) string {
	// Match only the form's known duration fields, never arbitrary parser text.
	for _, field := range []string{"interval", "timeout", "check_interval", "retry_interval", "age"} {
		if strings.HasSuffix(stage, "panel.settings.duration."+field) {
			return panelText(lang, field) + ": " + panelText(lang, "guidance_policy_duration")
		}
	}
	key := "guidance_inspect"
	switch {
	case strings.HasSuffix(stage, "recovery.backup_catalog.open"), strings.HasSuffix(stage, ".open_catalog"):
		key = "bk_unavailable"
	case strings.HasSuffix(stage, "panel.retention.age"):
		key = "ds_bad_age"
	case strings.HasSuffix(stage, "panel.retention.count"):
		key = "ds_bad_count"
	case strings.HasSuffix(stage, "panel.retention.conflict"), strings.HasSuffix(stage, "recovery.retention.selection"):
		key = "ds_changed"
	case strings.HasSuffix(stage, "panel.retention.confirm"):
		key = "ds_confirm"
	case strings.Contains(stage, "settings.uncertain") || strings.Contains(stage, "settings.publication"):
		key = "guidance_config_uncertain"
	case strings.Contains(stage, "settings.conflict"):
		key = "guidance_config_conflict"
	case strings.Contains(stage, "delivery") && (class == "validation" || class == "conflict" || class == "configuration"):
		key = "guidance_destination"
	case strings.HasSuffix(stage, "recovery.operator.writer_selection"):
		key = "bk_wrong_writer"
	case strings.Contains(stage, "restore.source"):
		key = "guidance_archive"
	case class == "outcome_unknown" || class == "publication_uncertain":
		key = "guidance_uncertain"
	case class == "database_authorization" || class == "database_configuration" || class == "configuration":
		key = "guidance_config"
	case class == "database_capacity" || class == "system" || class == "incomplete_io":
		key = "guidance_storage"
	case class == "database_connection" || class == "network" || strings.HasPrefix(class, "tls_"):
		key = "guidance_connection"
	case class == "timeout" || class == "canceled":
		key = "guidance_uncertain"
	case strings.HasPrefix(class, "database"):
		key = "guidance_database"
	case class == "validation" || class == "invalid_json" || class == "conflict":
		key = "guidance_archive"
	}
	return panelText(lang, key)
}
func panelStateGuidance(lang, state string) string {
	switch state {
	case "enrollment_pending", "admitted_no_contact", "revoked", "not_admitted", "contact_observed", "target_different", "identity_absent", "identity_different", "different_writer", "not_prepared", "successor_not_prepared", "restore_not_admitted":
		return panelText(lang, "guide_"+state)
	case "missing", "unavailable", "invalid_type", "size_mismatch", "changed_or_digest_mismatch", "invalid_archive", "record_invalid":
		return panelText(lang, "guidance_archive")
	case "outcome_unknown", "publication_uncertain", "restored_unverified", "preparing", "removal_uncertain":
		return panelText(lang, "guidance_uncertain")
	default:
		return ""
	}
}
