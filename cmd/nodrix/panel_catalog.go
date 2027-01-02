package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type metadataLabelRow struct{ Key, Value string }
type nodeMetadataDraft struct {
	Writer, Revision string
	Labels           []metadataLabelRow
	Groups           []string
}

func metadataDraft(n protocol.NodeInventory) *nodeMetadataDraft {
	d := &nodeMetadataDraft{Writer: n.ControllerWriterGeneration, Revision: "0"}
	if n.Metadata != nil {
		d.Revision = strconv.FormatInt(n.Metadata.Revision, 10)
		d.Groups = append([]string(nil), n.Metadata.Groups...)
		for k, v := range n.Metadata.Labels {
			d.Labels = append(d.Labels, metadataLabelRow{k, v})
		}
		sort.Slice(d.Labels, func(i, j int) bool { return d.Labels[i].Key < d.Labels[j].Key })
	}
	return d
}

func catalogRevision(s string) (int64, error) {
	v, e := strconv.ParseInt(s, 10, 64)
	if e != nil || v < 0 {
		return 0, panelError("catalog.revision", "Invalid revision; reload the current record.")
	}
	return v, nil
}

// Editor projects ordinary labels without changing the signed draft schema.
// Empty, multiline and duplicate entries remain editable in the full rows.
type nodeLabelEditor struct {
	DisplayName, Location, Country string
	Extra                          []metadataLabelRow
}

func (d nodeMetadataDraft) Editor() nodeLabelEditor {
	var edit nodeLabelEditor
	for _, row := range d.Labels {
		if row.Value != "" && !strings.ContainsAny(row.Value, "\r\n") {
			switch {
			case row.Key == "name" && edit.DisplayName == "":
				edit.DisplayName = row.Value
				continue
			case row.Key == "country_code" && edit.Country == "":
				edit.Country = row.Value
				continue
			case row.Key == "location" && edit.Location == "":
				edit.Location = row.Value
				continue
			}
		}
		edit.Extra = append(edit.Extra, row)
	}
	return edit
}

func readNodeMetadataForm(form url.Values) (*nodeMetadataDraft, error) {
	d := &nodeMetadataDraft{Writer: form.Get("writer_generation"), Revision: form.Get("expected_revision"), Groups: form["group_id"]}
	for _, key := range []string{"name", "location", "country_code"} {
		if value := form.Get("display_" + key); value != "" {
			d.Labels = append(d.Labels, metadataLabelRow{key, value})
		}
	}
	keys, values := form["label_key"], form["label_value"]
	for i, k := range keys {
		value := ""
		if i < len(values) {
			value = values[i]
		}
		d.Labels = append(d.Labels, metadataLabelRow{k, value})
	}
	if len(keys) != len(values) {
		return d, panelError("node_metadata.form", "Incomplete label rows.")
	}
	return d, nil
}

func parseNodeMetadataDraft(d *nodeMetadataDraft, node string) (controller.NodeMetadataChange, error) {
	revision, e := catalogRevision(d.Revision)
	v := controller.NodeMetadataChange{CatalogEdit: controller.CatalogEdit{WriterGeneration: d.Writer, ExpectedRevision: revision}, Node: node, Labels: map[string]string{}, Groups: []string{}}
	if e != nil {
		return v, e
	}
	for _, row := range d.Labels {
		if row.Key == "" && row.Value == "" {
			continue
		}
		if strings.TrimSpace(row.Key) == "" {
			return v, panelError("node_metadata.label", "A label needs a key.")
		}
		if _, exists := v.Labels[row.Key]; exists {
			return v, panelError("node_metadata.label", "Duplicate label key.")
		}
		v.Labels[row.Key] = row.Value
	}
	for _, g := range d.Groups {
		if g = strings.TrimSpace(g); g != "" {
			v.Groups = append(v.Groups, g)
		}
	}
	return v, nil
}

func (p *panel) operationalNodeMetadata(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "node")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	n, e := p.backup.store.Inventory(ctx, r.PathValue("node"))
	if e != nil {
		p.fail(w, r, v, "node.metadata.read", e)
		return
	}
	v.Ops.Node = &n
	d, e := readNodeMetadataForm(r.PostForm)
	v.Ops.NodeMetadata = d
	if e != nil {
		p.fail(w, r, v, "node.metadata", e)
		return
	}
	change, e := parseNodeMetadataDraft(d, n.Node)
	if e == nil {
		_, e = p.backup.store.SaveNodeMetadata(ctx, change, "panel-owner:"+p.cfg.Owner)
	}
	if e != nil {
		p.fail(w, r, v, "node.metadata", e)
		return
	}
	p.flash(r, "node", "node_metadata_saved", n.Node)
	p.redirect(w, r, "/nodes/"+url.PathEscape(n.Node))
}

// Keep unidentified endpoints in their own group, including older records.
func serviceRoleKey(role string) string {
	switch role {
	case "client", "ingress", "origin", "destination":
		return "service_role_" + role
	}
	return "service_role_unspecified"
}

func serviceSocket(address string, port any) string {
	p := fmt.Sprint(port)
	if p == "" || p == "0" {
		return address
	}
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		return address + ":" + p
	}
	return net.JoinHostPort(address, p)
}

type serviceEndpointRow struct{ ID, Address, Protocol, Port, Role string }
type serviceBindingRow struct {
	Selection controller.InspectSelection
	Endpoints string
}
type serviceDraft struct {
	ID, Name, Writer, Revision string
	Retired, Existing          bool
	Endpoints                  []serviceEndpointRow
	Bindings                   []serviceBindingRow
	Paths                      []string
	Options                    []controller.InspectSelection
	OptionNode, OptionSearch   string
	OptionNext                 string
}

type serviceBindingOption struct {
	Selection controller.InspectSelection
	Selected  bool
	Replace   bool
}

func (d *serviceDraft) BindingOptions() []serviceBindingOption {
	options := make([]serviceBindingOption, 0, len(d.Options))
	for _, selection := range d.Options {
		option := serviceBindingOption{Selection: selection}
		for _, binding := range d.Bindings {
			if binding.Selection.Node == selection.Node && binding.Selection.Resource == selection.Resource {
				option.Selected = binding.Selection == selection
				option.Replace = !option.Selected
				break
			}
		}
		options = append(options, option)
	}
	return options
}

type serviceBindingReview struct {
	Selection   controller.InspectSelection
	ServiceWide bool
	Endpoints   []serviceEndpointReview
}
type serviceEndpointReview struct {
	ID, Address, Protocol, Port string
	Found                       bool
}

// Review only the submitted associations. Endpoint roles and direction are
// not part of the catalog, and an unknown ID is not a resolved endpoint.
func (d *serviceDraft) BindingReview() []serviceBindingReview {
	var out []serviceBindingReview
	for _, binding := range d.Bindings {
		ids := strings.Fields(binding.Endpoints)
		row := serviceBindingReview{Selection: binding.Selection, ServiceWide: len(ids) == 0}
		for _, id := range ids {
			found := false
			for _, endpoint := range d.Endpoints {
				if endpoint.ID == id {
					row.Endpoints = append(row.Endpoints, serviceEndpointReview{endpoint.ID, endpoint.Address, endpoint.Protocol, endpoint.Port, true})
					found = true
				}
			}
			if !found {
				row.Endpoints = append(row.Endpoints, serviceEndpointReview{ID: id})
			}
		}
		out = append(out, row)
	}
	return out
}

func newServiceDraft(writer string) *serviceDraft {
	return &serviceDraft{Writer: writer, Revision: "0"}
}
func retainedServiceDraft(v controller.ServiceView) *serviceDraft {
	d := &serviceDraft{ID: v.Record.ID, Name: v.Record.Name, Writer: v.ControllerWriterGeneration, Revision: strconv.FormatInt(v.CurrentRevision, 10), Retired: v.Record.Retired, Existing: true}
	for _, e := range v.Record.Endpoints {
		port := ""
		if e.Port != 0 {
			port = strconv.FormatUint(uint64(e.Port), 10)
		}
		d.Endpoints = append(d.Endpoints, serviceEndpointRow{e.ID, e.Address, e.Protocol, port, e.Role})
	}
	for _, b := range v.Record.Bindings {
		d.Bindings = append(d.Bindings, serviceBindingRow{b.Selection, strings.Join(b.Endpoints, " ")})
	}
	for _, p := range v.Record.Paths {
		d.Paths = append(d.Paths, p.RunID)
	}
	return d
}

// Contextual attachment selection carries only the displayed record identity.
// SaveService re-reads the exact record/fence and derives its own scope.
func serviceAttachURL(row controller.ResourceInventory, snapshot *controller.ResourceSnapshot, source, epoch, writer string) string {
	return serviceAttachLink(false, row, snapshot, source, epoch, writer)
}
func serviceAttachLink(human bool, row controller.ResourceInventory, snapshot *controller.ResourceSnapshot, source, epoch, writer string) string {
	if snapshot == nil {
		return ""
	}
	return serviceBase(human) + "?" + url.Values{"attach": {serviceAttachmentJSON(row, snapshot, source, epoch, writer)}}.Encode()
}
func serviceAttachmentJSON(row controller.ResourceInventory, snapshot *controller.ResourceSnapshot, source, epoch, writer string) string {
	raw, _ := json.Marshal(controller.InspectSelection{Node: row.Node, Resource: row.Resource, Source: source, OperationID: snapshot.OperationID, Fence: row.Fence, Epoch: epoch, WriterGeneration: writer})
	return string(raw)
}
func serviceAttachNewLink(row controller.ResourceInventory, snapshot *controller.ResourceSnapshot, source, epoch, writer string) string {
	return serviceEditLink(true, "", serviceAttachmentJSON(row, snapshot, source, epoch, writer))
}
func parseServiceAttach(raw string) (*controller.InspectSelection, error) {
	if raw == "" {
		return nil, nil
	}
	var s controller.InspectSelection
	if json.Unmarshal([]byte(raw), &s) != nil || s.ID != "" || !protocol.ValidID(s.Node) || s.Resource == "" || !protocol.ValidID(s.OperationID) || s.Fence < 0 || (s.Source != "central" && s.Source != "returned") {
		return nil, panelError("service.attach", "Select an exact resource record from Connectivity.")
	}
	return &s, nil
}
func serviceBase(human bool) string {
	if human {
		return "/human/services"
	}
	return "/connectivity/services"
}
func serviceEditURL(id, attach string) string { return serviceEditLink(false, id, attach) }
func serviceEditLink(human bool, id, attach string) string {
	q := url.Values{}
	if id != "" {
		q.Set("id", id)
	}
	if attach != "" {
		q.Set("attach", attach)
	}
	return serviceBase(human) + "/edit?" + q.Encode()
}
func selectionJSON(s controller.InspectSelection) string { b, _ := json.Marshal(s); return string(b) }
func appendServiceAttachment(d *serviceDraft, s *controller.InspectSelection) {
	if s == nil {
		return
	}
	for i, b := range d.Bindings {
		if b.Selection.Node == s.Node && b.Selection.Resource == s.Resource {
			d.Bindings[i].Selection = *s
			return
		}
	}
	d.Bindings = append(d.Bindings, serviceBindingRow{Selection: *s})
}

// Service associations also support absent and older-fence observations;
// do not apply the more restrictive present-only connection reuse picker.
func serviceSelectableBindings(page controller.BrowsePage[controller.ResourceInventory]) []controller.InspectSelection {
	out := []controller.InspectSelection{}
	for _, row := range page.Items {
		for _, record := range []struct {
			source   string
			snapshot *controller.ResourceSnapshot
		}{{"central", row.CentralDesired}, {"returned", row.ReturnedState}} {
			if record.snapshot == nil || record.snapshot.OperationID == "" {
				continue
			}
			out = append(out, controller.InspectSelection{Node: row.Node, Resource: row.Resource, Source: record.source, OperationID: record.snapshot.OperationID, Fence: row.Fence, Epoch: page.Epoch, WriterGeneration: page.WriterGeneration})
		}
	}
	return out
}

// The picker exposes only the ordinary scoped resource browse projection.
// Saving independently rechecks the exact selection and service-save scope.
func (p *panel) serviceBindingOptions(w http.ResponseWriter, r *http.Request, s panelSession) {
	w.Header().Set("Cache-Control", "no-store")
	q, err := opQuery(r, "resources")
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
	var page controller.BrowsePage[controller.ResourceInventory]
	if s.Human != nil {
		var failure *humanCatalogFailure
		page, failure = humanCatalogCall[controller.BrowsePage[controller.ResourceInventory]](p, ctx, s, "resources", humanBrowseInput(q))
		if failure != nil {
			http.Error(w, panelText(panelLang(r), "read_unavailable"), failure.Status)
			return
		}
	} else {
		page, err = p.backup.store.ListResources(ctx, q)
		if err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, controller.ErrBrowseQuery) {
				status = http.StatusBadRequest
			}
			http.Error(w, panelText(panelLang(r), "read_unavailable"), status)
			return
		}
	}
	result := struct {
		Items      []controller.InspectSelection `json:"items"`
		NextCursor string                        `json:"next_cursor,omitempty"`
	}{Items: serviceSelectableBindings(page), NextCursor: page.NextCursor}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func (v panelPage) ServiceTab(view string, reset bool) string {
	q := url.Values{}
	if view != "" {
		q.Set("view", view)
	}
	if v.Ops != nil {
		if v.Ops.ServiceAttach != "" {
			q.Set("attach", v.Ops.ServiceAttach)
		}
		if !reset {
			if v.Ops.Query.Node != "" {
				q.Set("node", v.Ops.Query.Node)
			}
			if v.Ops.Query.Search != "" {
				q.Set("q", v.Ops.Query.Search)
			}
		}
	}
	if len(q) > 0 {
		return serviceBase(v.Human) + "?" + q.Encode()
	}
	return serviceBase(v.Human)
}

// A binding with no endpoint list is a dependency of the whole service.
// Do not infer a binding from an address, role or neighboring service.
func (v panelPage) EndpointNodes(s controller.ServiceSummary, id string) []string {
	var nodes []string
	if s.CanDetail && s.Detail != nil {
		for _, b := range s.Detail.Bindings {
			if (id == "" || len(b.Endpoints) == 0 || slices.Contains(b.Endpoints, id)) && !slices.Contains(nodes, b.Selection.Node) {
				nodes = append(nodes, b.Selection.Node)
			}
		}
	}
	return nodes
}

func (p *panel) loadServiceLabels(ctx context.Context, v *panelPage, s panelSession) {
	var nodes []string
	for _, svc := range v.Ops.Services {
		nodes = append(nodes, v.EndpointNodes(svc, "")...)
	}
	p.loadInventoryLabels(ctx, v, s, nodes)
}

func (p *panel) operationalServices(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "services")
	if ok {
		p.renderServiceInventory(w, r, s, v)
	}
}

func (p *panel) renderServiceInventory(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage) {
	params := r.URL.Query()
	attach := params.Get("attach")
	params.Del("attach")
	req := r.Clone(r.Context())
	req.URL.RawQuery = params.Encode()
	q, err := inventoryQuery(req, &v, "services")
	v.Ops.Query = q
	if err == nil {
		v.Ops.ServiceAttachment, err = parseServiceAttach(attach)
	}
	if err != nil {
		if v.Human {
			setHumanCatalogFailure(&v, localCatalogFailure(err))
			p.render(w, r, v, http.StatusUnprocessableEntity)
		} else {
			p.fail(w, r, v, "service.list", err)
		}
		return
	}
	v.Ops.ServiceAttach = attach
	if attach != "" {
		v.Inventory.values.Set("attach", attach)
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	page, failure, err := readInventory(ctx, p, s, v.Inventory, "services", q, p.backup.store.ListServices)
	if failure != nil {
		setHumanCatalogFailure(&v, failure)
		p.render(w, r, v, failure.Status)
		return
	}
	if err != nil {
		p.fail(w, r, v, "service.list", err)
		return
	}

	// Sort only list-level fields. A missing independent detail grant must not
	// expose port numbers, protocols or node bindings through their ordering.
	orderInventory(page.Items, v.Lang, v.Inventory.Sort, func(s controller.ServiceSummary, _ string) string { return s.Name }, func(s controller.ServiceSummary, key string) *float64 {
		var n float64
		switch key {
		case "endpoints":
			n = float64(s.Endpoints)
		case "bindings":
			n = float64(s.Bindings)
		case "revision":
			n = float64(s.Revision)
		default:
			return nil
		}
		return &n
	})
	start, end := v.Inventory.window(len(page.Items))
	v.Ops.ReadComplete, v.Ops.Services, v.Ops.AsOf = true, page.Items[start:end], page.AsOf
	p.loadServiceLabels(ctx, &v, s)
	if page.NextCursor != "" {
		q.Cursor = page.NextCursor
		next := q.Values()
		if v.InventoryView() == "endpoints" {
			next.Set("view", "endpoints")
		}
		if attach != "" {
			next.Set("attach", attach)
		}
		v.Ops.Next = "?" + next.Encode()
	}
	p.render(w, r, v, http.StatusOK)
}

func (p *panel) operationalServiceEdit(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "service_edit")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	id := r.URL.Query().Get("id")
	revision, e := catalogRevision("0")
	if rev := r.URL.Query().Get("revision"); rev != "" {
		revision, e = catalogRevision(rev)
	}
	if e != nil {
		p.fail(w, r, v, "service.read", e)
		return
	}
	attachment, e := parseServiceAttach(r.URL.Query().Get("attach"))
	if e != nil {
		p.fail(w, r, v, "service.read", e)
		return
	}
	if id == "" {
		if revision != 0 {
			p.fail(w, r, v, "service.read", panelError("service.revision", "Select a service identity first."))
			return
		}
		page, e := p.backup.store.ListServices(ctx, controller.BrowseQuery{Limit: 1})
		if e != nil {
			p.fail(w, r, v, "service.read", e)
			return
		}
		v.Ops.ServiceDraft = newServiceDraft(page.WriterGeneration)
	} else {
		view, e := p.backup.store.ReadService(ctx, id, revision)
		if e != nil {
			p.fail(w, r, v, "service.read", e)
			return
		}
		v.Ops.Service = &view
		if view.Record.Revision == view.CurrentRevision {
			v.Ops.ServiceDraft = retainedServiceDraft(view)
		}
	}
	if v.Ops.ServiceDraft != nil {
		appendServiceAttachment(v.Ops.ServiceDraft, attachment)
	}
	p.render(w, r, v, 200)
}

// Translate the safe, field-specific Controller validation stages for
// Owner and Human views alike. Do not reflect arbitrary input or errors.
func serviceRevisionConflict(stage, class string) bool {
	return class == "conflict" && stage == "panel.service.save/service.revision"
}

func serviceValidationKey(stage, class string) string {
	if serviceRevisionConflict(stage, class) {
		return "service_revision_changed"
	}
	if class != "validation" {
		return ""
	}
	field := stage[strings.LastIndex(stage, "/")+1:]
	const prefix = "service.validation."
	if !strings.HasPrefix(field, prefix) {
		return ""
	}
	switch field = strings.TrimPrefix(field, prefix); field {
	case "revision", "id", "name", "collections", "endpoint_role", "endpoint_id", "endpoint_address", "endpoint_protocol", "endpoint_port", "binding", "binding_endpoint", "path":
		return "service_invalid_" + field
	}
	return ""
}

func readServiceForm(form url.Values) (*serviceDraft, error) {
	d := &serviceDraft{ID: form.Get("service_id"), Name: form.Get("service_name"), Writer: form.Get("writer_generation"), Revision: form.Get("expected_revision"), Retired: form.Get("retired") == "yes", Existing: form.Get("existing") == "yes", Paths: form["path_run_id"]}
	ids, addresses, protocols, ports := form["endpoint_id"], form["endpoint_address"], form["endpoint_protocol"], form["endpoint_port"]
	roles, supplied := form["endpoint_role"]
	if !supplied {
		roles = make([]string, len(ids))
	}
	if len(ids) != len(roles) || len(ids) != len(addresses) || len(ids) != len(protocols) || len(ids) != len(ports) {
		return d, panelError("service.form", "Incomplete endpoint rows.")
	}
	for i, id := range ids {
		d.Endpoints = append(d.Endpoints, serviceEndpointRow{id, addresses[i], protocols[i], ports[i], roles[i]})
	}
	selections, endpoints := form["binding_selection"], form["binding_endpoints"]
	if len(selections) != len(endpoints) {
		return d, panelError("service.form", "Incomplete binding rows.")
	}
	for i, raw := range selections {
		s, e := parseServiceAttach(raw)
		if e != nil || s == nil {
			return d, panelError("service.form", "Invalid resource selection; select the exact resource again.")
		}
		d.Bindings = append(d.Bindings, serviceBindingRow{*s, endpoints[i]})
	}
	return d, nil
}
func parseServiceDraft(d *serviceDraft) (controller.ServiceChange, error) {
	revision, e := catalogRevision(d.Revision)
	c := controller.ServiceChange{CatalogEdit: controller.CatalogEdit{WriterGeneration: d.Writer, ExpectedRevision: revision}, ID: d.ID, Name: d.Name, Retired: d.Retired, Endpoints: []controller.ServiceEndpoint{}, Bindings: []controller.ServiceBindingSelection{}, PathRunIDs: []string{}}
	if e != nil {
		return c, e
	}
	for _, r := range d.Endpoints {
		if r.ID == "" && r.Address == "" && r.Protocol == "" && r.Port == "" && r.Role == "" {
			continue
		}
		port := uint64(0)
		if r.Port != "" {
			port, e = strconv.ParseUint(r.Port, 10, 16)
			if e != nil {
				return c, panelError("service.endpoint", "Invalid endpoint port.")
			}
		}
		c.Endpoints = append(c.Endpoints, controller.ServiceEndpoint{ID: r.ID, Address: r.Address, Protocol: r.Protocol, Port: uint16(port), Role: r.Role})
	}
	for _, b := range d.Bindings {
		c.Bindings = append(c.Bindings, controller.ServiceBindingSelection{Selection: b.Selection, Endpoints: append([]string{}, strings.Fields(b.Endpoints)...)})
	}
	for _, id := range d.Paths {
		if id = strings.TrimSpace(id); id != "" {
			c.PathRunIDs = append(c.PathRunIDs, id)
		}
	}
	return c, nil
}

// UI submissions without an explicit action only redisplay the draft. Keep
// the existing no-action save behavior for non-UI callers.
func serviceFormAction(form url.Values) string {
	action := form.Get("draft_action")
	if action == "" && form.Get("service_ui") == "1" {
		return "preview"
	}
	return action
}

// Draft actions only rearrange submitted fields or browse the independently
// authorized inventory. They never save a Controller revision.
func (p *panel) serviceDraftAction(ctx context.Context, s panelSession, d *serviceDraft, form url.Values) (*humanCatalogFailure, error) {
	action := serviceFormAction(form)
	remove := func(raw string, count int) (int, error) {
		i, err := strconv.Atoi(raw)
		if err != nil || i < 0 || i >= count {
			return 0, panelError("service.form", "Select a draft row.")
		}
		return i, nil
	}
	switch action {
	case "preview":
	case "add_endpoint":
		d.Endpoints = append(d.Endpoints, serviceEndpointRow{})
	case "add_path":
		d.Paths = append(d.Paths, "")
	case "remove_endpoint":
		i, err := remove(form.Get("draft_endpoint"), len(d.Endpoints))
		if err != nil {
			return nil, err
		}
		d.Endpoints = append(d.Endpoints[:i], d.Endpoints[i+1:]...)
	case "remove_binding":
		i, err := remove(form.Get("draft_binding"), len(d.Bindings))
		if err != nil {
			return nil, err
		}
		d.Bindings = append(d.Bindings[:i], d.Bindings[i+1:]...)
	case "remove_path":
		i, err := remove(form.Get("draft_path"), len(d.Paths))
		if err != nil {
			return nil, err
		}
		d.Paths = append(d.Paths[:i], d.Paths[i+1:]...)
	case "add_binding":
		sel, err := parseServiceAttach(form.Get("binding_option"))
		if err != nil || sel == nil {
			return nil, panelError("service.form", "Select an exact resource record.")
		}
		appendServiceAttachment(d, sel)
	case "browse", "browse_next":
		d.OptionNode, d.OptionSearch = form.Get("draft_node"), form.Get("draft_search")
		q := controller.BrowseQuery{Node: d.OptionNode, Search: d.OptionSearch, Limit: 25}
		if action == "browse_next" {
			q.Cursor = form.Get("draft_cursor")
		}
		var page controller.BrowsePage[controller.ResourceInventory]
		var err error
		if s.Human != nil {
			var failure *humanCatalogFailure
			page, failure = humanCatalogCall[controller.BrowsePage[controller.ResourceInventory]](p, ctx, s, "resources", humanBrowseInput(q))
			if failure != nil {
				return failure, nil
			}
		} else {
			page, err = p.backup.store.ListResources(ctx, q)
			if err != nil {
				return nil, err
			}
		}
		d.Options, d.OptionNext = serviceSelectableBindings(page), page.NextCursor
	default:
		return nil, panelError("service.form", "Invalid draft action.")
	}
	return nil, nil
}

func (p *panel) operationalServiceSave(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "service_edit")
	if !ok {
		return
	}
	d, e := readServiceForm(r.PostForm)
	v.Ops.ServiceDraft = d
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if d.Existing {
		if view, err := p.backup.store.ReadService(ctx, d.ID, 0); err == nil {
			v.Ops.Service = &view
		}
	}
	action := serviceFormAction(r.PostForm)
	if e == nil && action != "" && action != "save" {
		_, e = p.serviceDraftAction(ctx, s, d, r.PostForm)
		if e != nil {
			p.fail(w, r, v, "service.draft", e)
			return
		}
		p.render(w, r, v, http.StatusOK)
		return
	}
	if e == nil {
		var change controller.ServiceChange
		change, e = parseServiceDraft(d)
		if e == nil {
			_, e = p.backup.store.SaveService(ctx, change, "panel-owner:"+p.cfg.Owner)
		}
	}
	if e != nil {
		p.fail(w, r, v, "service.save", e)
		return
	}
	p.flash(r, "service_edit", "service_saved", d.ID)
	p.redirect(w, r, serviceEditURL(d.ID, ""))
}
