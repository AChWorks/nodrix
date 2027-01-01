package main

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
)

// Preserve only safe attempted fields for language/error recovery. HTML
// optional empty inputs are normalized, never duplicate or unknown keys.
func probePageQuery(r *http.Request, v *panelOperations, fields, optional []string) (url.Values, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	for _, key := range fields {
		v.Form[key] = values.Get(key)
	}
	if langs, ok := values["lang"]; ok {
		if len(langs) != 1 || (langs[0] != "en" && langs[0] != "fa") {
			err = controller.ErrBrowseQuery
		}
		values.Del("lang")
	}
	for _, key := range optional {
		if x := values[key]; len(x) == 1 && x[0] == "" {
			values.Del(key)
		}
	}
	if err != nil {
		return values, controller.ErrBrowseQuery
	}
	return values, nil
}

var probeFilterFields = []string{"node", "id", "source_group", "target_group", "kind", "source_network", "target_network"}
var probePolicyFields = []string{"source_age", "receipt_age", "contact_age"}

func (p *panel) operationalProbes(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "reachability")
	if !ok {
		return
	}
	fields := append(append([]string{}, probeFilterFields...), probePolicyFields...)
	values, err := probePageQuery(r, v.Ops, fields, probeFilterFields)
	if err == nil {
		if !values.Has("limit") {
			values.Set("limit", "25")
		}
		var q controller.ProbeQuery
		q, err = p.backup.store.ParseProbeQuery(values.Encode())
		if err == nil {
			for k, x := range q.Values() {
				v.Ops.Form[k] = x[0]
			}
			ctx, cancel := p.operationContext(r)
			defer cancel()
			page, readErr := p.backup.store.ListProbes(ctx, q)
			err = readErr
			if err == nil {
				v.Ops.ProbePage = &page
				v.Ops.ReadComplete = true
				if page.NextCursor != "" {
					q.Cursor = page.NextCursor
					v.Ops.Next = "?" + q.Values().Encode()
				}
			}
		} else {
			err = controller.ErrBrowseQuery
		}
	}
	if err != nil {
		p.fail(w, r, v, "reachability", err)
		return
	}
	p.render(w, r, v, 200)
}
func (p *panel) operationalProbe(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "probe_detail")
	if !ok {
		return
	}
	v.Ops.Form["node"], v.Ops.Form["id"] = r.PathValue("node"), r.PathValue("id")
	values, err := probePageQuery(r, v.Ops, probePolicyFields, nil)
	if err == nil {
		policy, policyErr := p.backup.store.ParseDiscoveryPolicy(values.Encode())
		if policyErr != nil {
			err = controller.ErrBrowseQuery
		} else {
			setProbePolicy(v.Ops.Form, policy)
			ctx, cancel := p.operationContext(r)
			defer cancel()
			report, readErr := p.backup.store.ReadProbe(ctx, v.Ops.Form["node"], v.Ops.Form["id"], policy)
			err = readErr
			if err == nil {
				v.Ops.Probe = &report
				v.Ops.ReadComplete = true
			}
		}
	}
	if err != nil {
		p.fail(w, r, v, "reachability.probe", err)
		return
	}
	p.render(w, r, v, 200)
}
func setProbePolicy(f map[string]string, p controller.DiscoveryPolicy) {
	f["source_age"], f["receipt_age"], f["contact_age"] = p.SourceMaxAge.String(), p.ReceiptMaxAge.String(), p.ContactMaxAge.String()
}

// This is a navigation hint only; the exact read rechecks the selected
// observation and all of its dependencies at the application boundary.
func humanCanReadProbe(a *controller.HumanAccount, r controller.ProbeReport) bool {
	if a == nil || !a.Allows("probe", r.Node, r.Resource, "") {
		return false
	}
	if r.Observation != nil {
		for _, d := range r.Observation.Spec.NativeDependencies() {
			if !a.Allows("probe", d.Node, d.Resource, "") {
				return false
			}
		}
	}
	return true
}

func probeDetailURL(human bool, node, id string, form map[string]string) string {
	base := "/monitoring/reachability/"
	if human {
		base = "/human/monitoring/reachability/"
	}
	q := url.Values{}
	for _, key := range probePolicyFields {
		if form[key] != "" {
			q.Set(key, form[key])
		}
	}
	u := base + url.PathEscape(node) + "/" + url.PathEscape(id)
	if len(q) != 0 {
		u += "?" + q.Encode()
	}
	return u
}

func doctorIncidentsURL(human bool, node, resource string) string {
	q := controller.IncidentBrowseQuery{Node: node, Resource: resource, State: "active"}
	return monitoringBase(human) + "?" + incidentBrowseValues(q).Encode()
}

var doctorIdentityFields = []string{"node", "resource", "source", "operation", "fence", "epoch", "writer_generation"}

func doctorQueryFields() []string {
	return append(append(append([]string{}, doctorIdentityFields...), probePolicyFields...), "diagnosis_operation_id")
}
func doctorQuery(r *http.Request, ops *panelOperations, store *controller.Store) (controller.DoctorQuery, error) {
	fields := doctorQueryFields()
	values, err := probePageQuery(r, ops, fields, nil)
	if err != nil {
		return controller.DoctorQuery{}, err
	}
	for _, k := range doctorIdentityFields {
		if a := values[k]; len(a) != 1 || (a[0] == "" && k != "writer_generation") {
			return controller.DoctorQuery{}, controller.ErrBrowseQuery
		}
		values.Del(k)
	}
	f := ops.Form
	fence, err := strconv.ParseInt(f["fence"], 10, 64)
	if err != nil || fence < 0 {
		return controller.DoctorQuery{}, controller.ErrBrowseQuery
	}
	cursor := values.Get("probe_cursor")
	if a, exists := values["probe_cursor"]; exists && (len(a) != 1 || cursor == "") {
		return controller.DoctorQuery{}, controller.ErrBrowseQuery
	}
	values.Del("probe_cursor")
	if a, exists := values["diagnosis_operation_id"]; exists && len(a) != 1 {
		return controller.DoctorQuery{}, controller.ErrBrowseQuery
	}
	diagnosisID := values.Get("diagnosis_operation_id")
	values.Del("diagnosis_operation_id")
	policy, err := store.ParseDiscoveryPolicy(values.Encode())
	if err != nil {
		return controller.DoctorQuery{}, controller.ErrBrowseQuery
	}
	setProbePolicy(f, policy)
	q := controller.DoctorQuery{Selection: controller.InspectSelection{Node: f["node"], Resource: f["resource"], Source: f["source"], OperationID: f["operation"], Fence: fence, Epoch: f["epoch"], WriterGeneration: f["writer_generation"]}, Policy: &policy, ProbeCursor: cursor, ProbeLimit: 25, DiagnosisOperationID: diagnosisID}
	return q, nil
}

func setDoctorReport(ops *panelOperations, report controller.DoctorReport) {
	ops.Doctor = &report
	ops.Diagnosis = doctorPresentationFor(report)
	ops.ReadComplete = true
	if report.Probes.NextCursor != "" {
		next := url.Values{}
		for _, k := range doctorQueryFields() {
			next.Set(k, ops.Form[k])
		}
		next.Set("probe_cursor", report.Probes.NextCursor)
		ops.Next = "?" + next.Encode()
	}
}

func (p *panel) operationalDoctor(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "diagnosis")
	if !ok {
		return
	}
	q, err := doctorQuery(r, v.Ops, p.backup.store)
	if err != nil {
		p.fail(w, r, v, "doctor.query", err)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	report, err := p.backup.store.ReadDoctor(ctx, q)
	if err != nil {
		p.fail(w, r, v, "doctor.read", err)
		return
	}
	setDoctorReport(v.Ops, report)
	p.doctorImpact(ctx, v.Ops)
	p.render(w, r, v, 200)
}
