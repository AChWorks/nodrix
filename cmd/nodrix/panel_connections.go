package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type panelConnectionChoice struct {
	Selection  controller.InspectSelection
	Raw        string
	Selected   bool
	Unobserved bool
}
type panelConnectionCapability struct {
	Node, State string
	Profiles    []string
	Discovery   *controller.NodeDiscovery `json:"-"`
}
type panelConnectionDraft struct {
	Retries                        map[int]batchRetry
	Batch                          *controller.CreationBatchReview
	BatchResult                    *controller.CreationBatchResult
	Values                         url.Values
	Nodes                          []protocol.NodeInventory
	Choices                        []panelConnectionChoice
	Capabilities                   []panelConnectionCapability
	Suggestions                    *controller.ConnectionSuggestions
	SelectionChanged               bool
	Review                         *controller.CreationOwnerReview
	Raw, Signature, Outcome        string
	ReviewRevision                 string
	AdvisoryIncomplete             bool
	ReuseIncomplete                bool
	Group                          *controller.ConnectionChange
	Mappings, Proxies, PortRanges  []map[string]string
	ModeEvidence, TransferEvidence map[string]string
	ModeUnspecified                bool
}

func connectionBase(human bool) string {
	if human {
		return "/human/connections"
	}
	return "/connectivity/connections"
}
func connectionURL(kind, id string) string { return connectionLink(false, kind, id) }
func connectionLink(human bool, kind, id string) string {
	return connectionBase(human) + "/" + url.PathEscape(kind) + "/" + url.PathEscape(id)
}
func connectionMemberDiagnosisURL(human bool, s controller.InspectSelection) string {
	base := "/connectivity/diagnosis"
	if human {
		base = "/human/diagnosis"
	}
	return base + "?" + url.Values{"node": {s.Node}, "resource": {s.Resource}, "source": {s.Source}, "operation": {s.OperationID}, "fence": {strconv.FormatInt(s.Fence, 10)}, "epoch": {s.Epoch}, "writer_generation": {s.WriterGeneration}}.Encode()
}

func connectionServiceURL(s controller.InspectSelection) string {
	return "/connectivity/services?" + url.Values{"attach": {selectionJSON(s)}}.Encode()
}

// Only explicit current retained STL members can select a history read.
// Historical group revisions and replaced records must not acquire the
// current resource's traffic by sharing a node/resource key.
func connectionTrafficSelection(d *controller.ConnectionDetail, node, resource string) bool {
	if d == nil || node == "" || resource == "" || protocol.TelemetryKind(resource) != protocol.TelemetrySTL ||
		(d.Group != nil && d.Revision != d.CurrentRevision) {
		return false
	}
	for _, m := range d.Evidence.Members {
		if m.RecordState == "retained_match" && m.Selection.Node == node && m.Selection.Resource == resource {
			return true
		}
	}
	return false
}

func connectionTrafficURL(human bool, d *controller.ConnectionDetail, sel controller.InspectSelection) string {
	q := url.Values{"traffic_node": {sel.Node}, "traffic_resource": {sel.Resource}}
	return connectionLink(human, d.Kind, d.ID) + "?" + q.Encode() + "#connection-view-traffic"
}

// Inline traffic belongs to the selected native revision, not merely its
// reusable resource key. Both interval endpoints must match exact intent.
func connectionTrafficRates(rates *controller.MonitoringRates, expected evidence.RuntimeExpectation) bool {
	if rates.State != "historical" || expected.Validate() != nil {
		return false
	}
	matches := func(id *controller.MonitoringLinkIdentity) bool {
		return id != nil && id.Fence != nil && id.Node == expected.Node && id.Epoch == expected.Epoch &&
			id.Resource == expected.Resource && *id.Fence == expected.Fence && id.SpecSHA256 == expected.SpecSHA256
	}
	rows := make([]controller.MonitoringRateRow, 0, len(rates.Rows))
	for _, row := range rates.Rows {
		if !matches(row.LinkIdentity) {
			continue
		}
		if row.Link != nil && row.Link.From != nil && !matches(row.LinkPreviousIdentity) {
			row.Link = &controller.MonitoringRateInterval[evidence.LinkCounterInterval]{}
		}
		rows = append(rows, row)
	}
	rates.Rows = rows
	return len(rows) > 0
}

func (p *panel) fillConnectionTraffic(ctx context.Context, r *http.Request, s panelSession, v *panelPage) {
	node, resource := r.URL.Query().Get("traffic_node"), r.URL.Query().Get("traffic_resource")
	if node == "" && resource == "" {
		return
	}
	if !connectionTrafficSelection(v.Ops.Connection, node, resource) {
		v.Ops.ConnectionTrafficUnavailable = true
		return
	}
	query := p.cfg.recentLinkRatesQuery(resource, nil)
	var rates controller.MonitoringRates
	var err error
	if v.Human {
		if s.Human == nil || p.humanAccess == nil {
			v.Ops.ConnectionTrafficUnavailable = true
			return
		}
		rates, err = p.humanAccess.ReadMonitoringRates(ctx, *s.Human, node, query, "")
	} else {
		rates, err = p.backup.store.ReadMonitoringRates(ctx, node, query, "")
	}
	if err != nil {
		v.Ops.ConnectionTrafficUnavailable = true
		return
	}
	var expected *evidence.RuntimeExpectation
	for _, member := range v.Ops.Connection.Evidence.Members {
		if member.RecordState == "retained_match" && member.Selection.Node == node && member.Selection.Resource == resource && member.Runtime != nil {
			e := member.Runtime.Expectation
			if e.Node == node && e.Resource == resource && e.Fence == member.Selection.Fence {
				expected = &e
			}
			break
		}
	}
	if expected == nil || !connectionTrafficRates(&rates, *expected) {
		v.Ops.ConnectionTrafficUnavailable = true
		return
	}
	v.Ops.MonitoringRates = &rates
	v.Ops.ConnectionTrafficNode = node
}
func (p *panel) operationalConnections(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "connections")
	if !ok {
		return
	}
	p.renderTunnelInventory(w, r, s, v)
}
func (p *panel) connectionDetail(ctx context.Context, v *panelPage, kind, id string, revision int64) error {
	x, status, err := p.backup.store.ReadPanelConnectionDetail(ctx, controller.ConnectionSelection{Kind: kind, ID: id, Revision: revision}, p.cfg.Owner)
	if err != nil {
		return err
	}
	v.Ops.Connection = &x
	v.Ops.PathNodeNames, _ = p.backup.store.PathNodeNames(ctx, x.Nodes)
	v.Ops.ReadComplete = true
	v.Ops.ConnectionStatus = status
	if status != nil {
		v.Ops.ConnectionOwner = p.cfg.Owner
	}
	return nil
}
func (p *panel) operationalConnectionDetail(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "connection_detail")
	if !ok {
		return
	}
	revision := int64(0)
	if raw := r.URL.Query().Get("revision"); raw != "" {
		var err error
		revision, err = catalogRevision(raw)
		if err != nil {
			p.fail(w, r, v, "connections.revision", err)
			return
		}
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err := p.connectionDetail(ctx, &v, r.PathValue("kind"), r.PathValue("id"), revision); err != nil {
		p.fail(w, r, v, "connections.detail", err)
		return
	}
	if v.Ops.Connection != nil {
		p.loadInventoryLabels(ctx, &v, s, slices.Clone(v.Ops.Connection.Nodes))
	}
	p.fillConnectionTraffic(ctx, r, s, &v)
	p.fillConnectionCorrection(ctx, s, &v)
	p.readAutomaticChecks(ctx, &v)
	p.render(w, r, v, 200)
}
func newPanelConnectionDraft(values url.Values) *panelConnectionDraft {
	if values == nil {
		values = url.Values{}
	}
	d := &panelConnectionDraft{Values: values, ModeUnspecified: values.Get("mode") == "" && !values.Has("configured_mode")}
	if d.Values.Get("workflow_id") == "" {
		d.Values.Set("workflow_id", "connection-"+diagnostic.NewRequestID())
	}
	if d.Values.Get("connectivity") == "" {
		d.Values.Set("connectivity", "direct")
	}
	if d.Values.Get("mode") == "" {
		d.Values.Set("mode", "gre")
	}
	if d.Values.Get("transfer") == "" {
		d.Values.Set("transfer", "none")
	}
	if d.Values.Get("server_side") == "" {
		d.Values.Set("server_side", "a")
	}
	d.SelectionChanged = transitionConnectionDraft(d.Values)
	d.Mappings, _ = nativeFormRows(values, []string{"entry", "end_port", "backend"})
	d.Proxies, _ = nativeFormRows(values, frpProxyColumns(values, connectionProxyBase))
	d.PortRanges, _ = nativeFormRows(values, frpPortFields)
	if len(d.Mappings) == 0 {
		d.Mappings = []map[string]string{{}}
	}
	if len(d.PortRanges) == 0 {
		d.PortRanges = []map[string]string{{}}
	}
	if len(d.Proxies) == 0 {
		d.Proxies = []map[string]string{{"proxy_protocol": "tcp"}}
	}
	return d
}
func (p *panel) fillConnectionDraft(ctx context.Context, d *panelConnectionDraft) error {
	defer qualifyConnectionChoices(d)
	d.Capabilities = nil
	// A page of suggestions is not a fleet admission cap. Exact node
	// identifiers remain editable; the selected pair is checked by Store.
	page, err := p.backup.store.ListNodes(ctx, controller.BrowseQuery{Limit: 25})
	if err != nil {
		d.ReuseIncomplete = d.Values.Get("connectivity") == "existing"
		preserveConnectionReuseChoices(d)
		return err
	}
	d.Nodes = page.Items
	for _, node := range []string{d.Values.Get("node_a"), d.Values.Get("node_b")} {
		if node == "" || !protocol.ValidID(node) {
			continue
		}
		r, err := p.backup.store.ReadNodeDiscovery(ctx, node, p.backup.store.DiscoveryPolicy())
		if err != nil {
			d.Capabilities = append(d.Capabilities, connectionCapability(node, nil))
		} else {
			d.Capabilities = append(d.Capabilities, connectionCapability(node, &r))
		}
	}
	return fillConnectionReuseChoices(d, func(q controller.BrowseQuery) (controller.BrowsePage[controller.InspectSelection], error) {
		page, err := p.backup.store.ListResources(ctx, q)
		if err != nil {
			return controller.BrowsePage[controller.InspectSelection]{}, err
		}
		return controller.BrowsePage[controller.InspectSelection]{Items: controller.ConnectionSelectableMembers(page), NextCursor: page.NextCursor}, nil
	})
}

// Each caller supplies its own authorized read. Publish only complete
// per-node results, then restore unverified submissions as form values.
func fillConnectionReuseChoices(d *panelConnectionDraft, read func(controller.BrowseQuery) (controller.BrowsePage[controller.InspectSelection], error)) error {
	d.Choices, d.ReuseIncomplete = nil, false
	if d.Values.Get("connectivity") != "existing" {
		return nil
	}
	var firstErr error
	for _, node := range []string{d.Values.Get("node_a"), d.Values.Get("node_b")} {
		if !protocol.ValidID(node) {
			continue
		}
		q := controller.BrowseQuery{Node: node, Limit: 25}
		var choices []panelConnectionChoice
		for {
			page, err := read(q)
			if err != nil {
				d.ReuseIncomplete = true
				if firstErr == nil {
					firstErr = err
				}
				break
			}
			for _, sel := range page.Items {
				raw := selectionJSON(sel)
				choices = append(choices, panelConnectionChoice{Selection: sel, Raw: raw, Selected: slices.Contains(d.Values["reuse"], raw)})
			}
			if page.NextCursor == "" {
				d.Choices = append(d.Choices, choices...)
				break
			}
			q.Cursor = page.NextCursor
		}
	}
	preserveConnectionReuseChoices(d)
	return firstErr
}

// Submitted selections are form values, not current inventory observations.
// The typed operation rechecks them before admitting any effect.
func preserveConnectionReuseChoices(d *panelConnectionDraft) {
	for _, raw := range d.Values["reuse"] {
		if slices.ContainsFunc(d.Choices, func(c panelConnectionChoice) bool { return c.Raw == raw }) {
			continue
		}
		sel, err := parseServiceAttach(raw)
		if err == nil && sel != nil && (sel.Node == d.Values.Get("node_a") || sel.Node == d.Values.Get("node_b")) {
			d.Choices = append(d.Choices, panelConnectionChoice{Selection: *sel, Raw: raw, Selected: true, Unobserved: true})
		}
	}
}

// The picker is advisory and uses the existing node browse contract and
// current caller authority. Exact manual selections are still checked by the
// native preview; an inventory grant is not a new creation prerequisite.
func (p *panel) connectionNodeOptions(w http.ResponseWriter, r *http.Request, s panelSession) {
	w.Header().Set("Cache-Control", "no-store")
	q, err := opQuery(r, "nodes")
	if err != nil {
		http.Error(w, panelText(panelLang(r), "read_unavailable"), http.StatusBadRequest)
		return
	}
	if p.backup == nil || p.backup.store == nil {
		http.Error(w, panelText(panelLang(r), "read_unavailable"), http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	var page controller.BrowsePage[protocol.NodeInventory]
	if s.Human != nil {
		var failure *humanCatalogFailure
		page, failure = humanCatalogCall[controller.BrowsePage[protocol.NodeInventory]](p, ctx, s, "nodes", humanBrowseInput(q))
		if failure != nil {
			http.Error(w, panelText(panelLang(r), "read_unavailable"), failure.Status)
			return
		}
	} else {
		page, err = p.backup.store.ListNodes(ctx, q)
		if err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, controller.ErrBrowseQuery) {
				status = http.StatusBadRequest
			}
			http.Error(w, panelText(panelLang(r), "read_unavailable"), status)
			return
		}
	}
	// Owner grant pickers can display a name beside the authoritative ID.
	// Keep human pickers ID-only and omit all other inventory and labels.
	result := struct {
		Labels     map[string]string `json:"labels,omitempty"`
		Names      map[string]string `json:"names,omitempty"`
		Items      []string          `json:"items"`
		NextCursor string            `json:"next_cursor,omitempty"`
	}{Items: make([]string, 0, len(page.Items)), NextCursor: page.NextCursor}
	locale := panelPage{Lang: panelLang(r)}
	for _, n := range page.Items {
		result.Items = append(result.Items, n.Node)
		if s.Human == nil {
			if result.Labels == nil {
				result.Labels = make(map[string]string)
			}
			place := locale.NodePlace(n)
			label := n.Node
			if name := panelNodeName(n); name != n.Node {
				label += " · " + name
			}
			result.Labels[n.Node] = strings.TrimSpace(place.Flag + " " + label + " · " + place.Location)
			if name := panelNodeName(n); name != n.Node {
				if result.Names == nil {
					result.Names = make(map[string]string)
				}
				result.Names[n.Node] = name
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// Only references from authorized, present, current-fence retained
// resources are presented. The typed operation owns actual validation.
func (p *panel) connectionCredentialOptions(w http.ResponseWriter, r *http.Request, s panelSession) {
	w.Header().Set("Cache-Control", "no-store")
	q, err := opQuery(r, "resources")
	if err != nil || !protocol.ValidID(q.Node) || (q.Engine != "frp" && q.Engine != "backhaul") {
		http.Error(w, panelText(panelLang(r), "read_unavailable"), http.StatusBadRequest)
		return
	}
	if p.backup == nil || p.backup.store == nil {
		http.Error(w, panelText(panelLang(r), "read_unavailable"), http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	var page controller.BrowsePage[controller.ConnectionCredentialReference]
	if s.Human != nil {
		page, err = p.humanAccess.ConnectionCredentialReferences(ctx, *s.Human, q)
	} else {
		page, err = p.backup.store.ListConnectionCredentialReferences(ctx, q)
	}
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, controller.ErrDenied) {
			status = http.StatusForbidden
		}
		if errors.Is(err, controller.ErrBrowseQuery) {
			status = http.StatusBadRequest
		}
		http.Error(w, panelText(panelLang(r), "read_unavailable"), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}

func (p *panel) operationalConnectionNew(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "connection_new")
	if !ok {
		return
	}
	d := newPanelConnectionDraft(r.URL.Query())
	v.Ops.ConnectionDraft = d
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err := p.fillConnectionDraft(ctx, d); err != nil {
		p.fail(w, r, v, "connections.selection", err)
		return
	}
	p.fillConnectionSuggestions(ctx, s, d, true)
	p.render(w, r, v, 200)
}
func preparePanelConnection(d *panelConnectionDraft, review controller.CreationOwnerReview, s panelSession) error {
	raw, err := json.Marshal(review)
	if err != nil {
		return err
	}
	d.Review = &review
	d.Raw = string(raw)
	// Distinct domain from ordinary single-command preview.
	d.Signature = operationSignature(s.ViewKey, "connection\x00"+d.Raw)
	return nil
}
func (p *panel) operationalConnectionPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "connection_new")
	if !ok {
		return
	}
	d, editing, apply, rowErr := postedConnectionDraft(r.PostForm, true)
	v.Ops.ConnectionDraft = d
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if editing || strings.HasSuffix(r.URL.Path, "/suggest") {
		if err := p.fillConnectionDraft(ctx, d); err != nil {
			d.AdvisoryIncomplete = true
		}
		p.fillConnectionSuggestions(ctx, s, d, apply)
		if rowErr != nil {
			p.fail(w, r, v, "connections.preview", rowErr)
			return
		}
		p.render(w, r, v, http.StatusOK)
		return
	}
	var err error
	if d.Values.Has(stagedPath) {
		var draft controller.CreationBatchDraft
		draft, err = d.batchDraft()
		if err == nil {
			var review controller.CreationBatchReview
			review, err = p.backup.store.PreviewPanelCreationBatch(ctx, draft, p.cfg.Owner)
			if err == nil {
				err = d.prepareBatch(review, s, "")
			}
		}
	} else {
		var selection controller.PairCreationDraft
		selection, err = connectionFormDraft(d.Values)
		if err == nil && !connectionHasEffects(selection) {
			// An existing-only association is metadata, not an invented native job.
			group := connectionGroupDraft(selection, p.backup.store.WriterGeneration())
			d.Group = &group
		} else if err == nil {
			var review controller.CreationOwnerReview
			review, err = p.backup.store.PreviewPanelCreationPair(ctx, selection, p.cfg.Owner)
			if err == nil {
				err = preparePanelConnection(d, review, s)
			}
		}
	}
	if err != nil {
		// Preserve entered fields even if contextual inventory is unavailable.
		if refillErr := p.fillConnectionDraft(ctx, d); refillErr != nil {
			d.AdvisoryIncomplete = true
		}
		p.fillConnectionSuggestions(ctx, s, d, false)
		p.fail(w, r, v, "connections.preview", err)
		return
	}
	p.render(w, r, v, 200)
}
func (p *panel) operationalConnectionConfirm(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "connection_new")
	if !ok {
		return
	}
	raw, sig := r.PostForm.Get("prepared"), r.PostForm.Get("signature")
	if r.PostForm.Get("batch") == "yes" {
		d := &panelConnectionDraft{Raw: raw, Signature: sig}
		if !d.verifyBatch(s) {
			p.fail(w, r, v, "connections.confirm", connectionFormError("Review the exact paths again."))
			return
		}
		v.Ops.ConnectionDraft = d
		if r.PostForm.Get("confirm") != "yes" {
			p.fail(w, r, v, "connections.confirm", connectionFormError("Confirm the reviewed paths."))
			return
		}
		ctx, cancel := p.operationContext(r)
		defer cancel()
		result, err := p.backup.store.ConfirmPanelCreationBatch(ctx, *d.Batch, p.cfg.Owner)
		if err != nil {
			d.Outcome = submissionOutcome(err)
			p.fail(w, r, v, "connections.confirm", err)
			return
		}
		d.setBatchResult(&result, s)
		p.render(w, r, v, http.StatusOK)
		return
	}
	var review controller.CreationOwnerReview
	if !hmac.Equal([]byte(operationSignature(s.ViewKey, "connection\x00"+raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &review) != nil {
		p.fail(w, r, v, "connections.confirm", connectionFormError("Review the exact connection again."))
		return
	}
	d := &panelConnectionDraft{Review: &review, Raw: raw, Signature: sig}
	v.Ops.ConnectionDraft = d
	if r.PostForm.Get("confirm") != "yes" {
		p.fail(w, r, v, "connections.confirm", connectionFormError("Confirm the reviewed connection."))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	plan, err := p.backup.store.ConfirmPanelCreation(ctx, review, p.cfg.Owner)
	if err != nil {
		d.Outcome = submissionOutcome(err)
		p.fail(w, r, v, "connections.confirm", err)
		return
	}
	p.flash(r, "connection_detail", "connection_confirmed", plan.WorkflowID)
	p.redirect(w, r, monitorNext("workflow", plan.WorkflowID, r.PostForm))
}
func (p *panel) operationalConnectionCorrection(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "connection_new")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	draft, err := readConnectionCorrection(r.PostForm)
	if err != nil {
		p.fail(w, r, v, "connections.correction", err)
		return
	}
	typed := hasCorrectionFields(r.PostForm)
	err = applySignedCorrectionFields(s, &draft, r.PostForm)
	var review controller.CreationOwnerReview
	if err == nil {
		review, err = p.backup.store.PreviewPanelCreationCorrection(ctx, draft, p.cfg.Owner)
	}
	if err != nil {
		if typed {
			// Re-read before presenting failed input: a concurrent
			// revision or terminal outcome must not inherit old edits.
			current, e := p.backup.store.ReadPanelCreation(ctx, draft.WorkflowID, p.cfg.Owner)
			if e == nil && current.Plan.Revision == draft.ExpectedPlanRevision && current.History.Revision == draft.ExpectedStageRevision && connectionCanRetry(&current, p.cfg.Owner) {
				v.Page = "connection_detail"
				v.Ops.ConnectionStatus, v.Ops.ConnectionOwner = &current, p.cfg.Owner
				v.Ops.CorrectionValues = r.PostForm
				p.fillConnectionCorrection(ctx, s, &v)
			}
		}
		p.fail(w, r, v, "connections.correction", err)
		return
	}
	d := &panelConnectionDraft{}
	v.Ops.ConnectionDraft = d
	if err = preparePanelConnection(d, review, s); err != nil {
		p.fail(w, r, v, "connections.correction", err)
		return
	}
	p.render(w, r, v, 200)
}
func (p *panel) operationalConnectionGroupSave(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "connection_new")
	if !ok {
		return
	}
	change, err := readConnectionGroup(r.PostForm)
	v.Ops.ConnectionDraft = &panelConnectionDraft{Group: &change}
	if r.PostForm.Get("confirm") != "yes" && err == nil {
		err = connectionFormError("Confirm the selected metadata change.")
	}
	if err == nil {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		_, err = p.backup.store.SaveConnection(ctx, change, "panel-owner:"+p.cfg.Owner)
	}
	if err != nil {
		p.fail(w, r, v, "connections.group", err)
		return
	}
	kind, key := "group", "connection_saved"
	if change.Kind == "workflow" {
		kind, key = "workflow", "connection_name_saved"
	}
	p.flash(r, "connection_detail", key, change.ID)
	p.redirect(w, r, monitorNext(kind, change.ID, r.PostForm))
}
func connectionCanRetry(s *controller.CreationOwnerStatus, owner string) bool {
	if s == nil || s.Plan.Origin != "panel-owner" || s.Plan.Actor != "panel-owner:"+owner {
		return false
	}
	if s.CanRetryRejected() {
		return true
	}
	for _, stage := range s.CorrectionRemainingStages() {
		if len(stage.Dependencies) != 0 {
			return true
		}
	}
	return false
}

// Both browser roles use the same exact retained-reference projection.
func (p *panel) fillConnectionCorrection(ctx context.Context, s panelSession, v *panelPage) {
	status := v.Ops.ConnectionStatus
	if status == nil || v.Human && !humanConnectionCanCorrect(v.HumanView, status) ||
		!v.Human && !connectionCanRetry(status, v.Ops.ConnectionOwner) {
		return
	}
	setCorrectionView(s, v.Ops)
	hasDependencies := false
	for _, stage := range status.CorrectionRemainingStages() {
		hasDependencies = hasDependencies || len(stage.Dependencies) != 0
	}
	if !hasDependencies {
		return
	}
	q := controller.BrowseQuery{Limit: 25}
	var choices []panelConnectionChoice
	for {
		var page controller.BrowsePage[controller.InspectSelection]
		var err error
		if v.Human {
			page, err = p.humanAccess.ConnectionCorrectionSelections(ctx, *s.Human, q)
		} else {
			var resources controller.BrowsePage[controller.ResourceInventory]
			resources, err = p.backup.store.ListResources(ctx, q)
			page.Items, page.NextCursor = controller.ConnectionSelectableMembers(resources), resources.NextCursor
		}
		if err != nil {
			v.Ops.CorrectionIncomplete = true
			return
		}
		for _, sel := range page.Items {
			choices = append(choices, panelConnectionChoice{Selection: sel, Raw: selectionJSON(sel)})
		}
		if page.NextCursor == "" {
			v.Ops.CorrectionChoices = choices
			return
		}
		q.Cursor = page.NextCursor
	}
}

func connectionRejected(s *controller.CreationOwnerStatus) []controller.CreationStageChild {
	var result []controller.CreationStageChild
	if s == nil || len(s.History.Stages) == 0 || s.History.Revision == s.Plan.BaseStageRevision {
		return result
	}
	for _, c := range s.History.Stages[len(s.History.Stages)-1].Children {
		if c.Job != nil && c.Job.State == "rejected" {
			result = append(result, c)
		}
	}
	return result
}

func connectionResourceJSON(r protocol.Resource) string {
	b, _ := json.MarshalIndent(r, "", "  ")
	return string(b)
}
func connectionCommandJSON(c protocol.Command) string {
	if c.QuickPairing != nil {
		if c.QuickPairing.UsesHistoricalSource() {
			b, _ := json.MarshalIndent(c.QuickPairing, "", "  ")
			return string(b)
		}
		b, _ := json.MarshalIndent(c.QuickPairing.Selection, "", "  ")
		return string(b)
	}
	return connectionResourceJSON(c.Resource)
}
func isBackhaulTransfer(t string) bool { return strings.HasPrefix(t, "backhaul:") }
func connectionTLS(t string) bool {
	m, ok := strings.CutPrefix(t, "backhaul:")
	p, found := protocol.BackhaulProfile(m)
	return ok && found && p.TLS
}

// Both presentation paths parse the same selected revisions and member inputs.
func readConnectionCorrection(form url.Values) (controller.CreationCorrectionDraft, error) {
	rev, e := catalogRevision(form.Get("plan_revision"))
	stage, e2 := catalogRevision(form.Get("stage_revision"))
	if e != nil || e2 != nil {
		return controller.CreationCorrectionDraft{}, connectionFormError("Reload the current workflow revision.")
	}
	draft := controller.CreationCorrectionDraft{WorkflowID: form.Get("workflow_id"), ExpectedPlanRevision: rev, ExpectedStageRevision: stage}
	for _, id := range form["retry"] {
		draft.Operations = append(draft.Operations, controller.CreationOperationChange{OperationID: id})
	}
	stages, before, after := form["dependency_stage"], form["dependency_before"], form["dependency_after"]
	if len(stages) != len(before) || len(before) != len(after) {
		return controller.CreationCorrectionDraft{}, connectionFormError("Reload the exact dependency selections.")
	}
	for i, raw := range after {
		if raw == "" {
			continue
		}
		b, err := parseServiceAttach(before[i])
		a, err2 := parseServiceAttach(raw)
		if err != nil || err2 != nil || b == nil || a == nil || !protocol.ValidID(stages[i]) {
			return controller.CreationCorrectionDraft{}, connectionFormError("Select exact retained dependency records.")
		}
		draft.Dependencies = append(draft.Dependencies, controller.CreationDependencyChange{StageID: stages[i], Before: *b, After: *a})
	}
	return draft, nil
}

func readConnectionGroup(form url.Values) (controller.ConnectionChange, error) {
	rev, err := catalogRevision(form.Get("expected_revision"))
	change := controller.ConnectionChange{Kind: form.Get("kind"), ID: form.Get("id"), CatalogEdit: controller.CatalogEdit{WriterGeneration: form.Get("writer_generation"), ExpectedRevision: rev}, ConnectionDocument: controller.ConnectionDocument{Name: form.Get("name"), Retired: form.Get("retired") == "yes", Members: []controller.InspectSelection{}}}
	if a, b := form.Get("node_a"), form.Get("node_b"); a != "" || b != "" {
		change.Pair = &controller.CreationPair{NodeA: a, NodeB: b}
	}
	for _, raw := range form["member"] {
		if err != nil {
			break
		}
		var sel *controller.InspectSelection
		sel, err = parseServiceAttach(raw)
		if err == nil && sel != nil {
			change.Members = append(change.Members, *sel)
		} else if err == nil {
			err = connectionFormError("Invalid selected member.")
		}
	}
	return change, err
}

func connectionCapability(node string, r *controller.NodeDiscovery) panelConnectionCapability {
	c := panelConnectionCapability{Node: node, State: "unknown"}
	if r == nil {
		return c
	}
	c.State = r.Selection.State
	c.Discovery = r
	if r.Report != nil {
		for _, a := range r.Report.Adapters {
			for _, m := range a.Profiles {
				c.Profiles = append(c.Profiles, nativeEngineModeLabel(a.Adapter, m.Mode)+" · "+m.Role)
			}
		}
		slices.Sort(c.Profiles)
		c.Profiles = slices.Compact(c.Profiles)
	}
	return c
}

// Group the already scoped member observations. Never infer peer or
// end-to-end delivery from a local check or workflow completion.
type localCheckCount struct {
	Key   string
	Count int
}

func localChecks(rows []controller.ConnectionListMember) []localCheckCount {
	counts := map[string]int{}
	for _, row := range rows {
		key := "net_pending"
		switch row.State {
		case "local_ready":
			key = "net_members"
		case "local_not_ready":
			key = "net_failed"
		case "not_read":
			key = "net_restricted"
		}
		counts[key]++
	}
	var out []localCheckCount
	for _, key := range []string{"net_failed", "net_pending", "net_restricted", "net_members"} {
		if counts[key] > 0 {
			out = append(out, localCheckCount{key, counts[key]})
		}
	}
	return out
}
