package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

const pathPage = "/connectivity/path-qualification"

func panelPathNodeName(names map[string]string, id string) string {
	if name := strings.TrimSpace(names[id]); name != "" && name != id {
		return name + " (" + id + ")"
	}
	return id
}

func pathIntentNodes(run protocol.PathRun) []string {
	var ids []string
	for _, d := range run.Directions {
		ids = append(ids, d.Sender.Node, d.Receiver.Node)
	}
	return ids
}

type panelPathReading struct {
	controller.PathRunDirectionSummary
	ID      string
	Reading *evidence.ReceiverMeasurement
}

// Retain only explicitly matched directions. Different workloads or
// endpoints must never be summarized as a single bidirectional result.
func latestPathReadings(runs []controller.PathRunSummary, results map[string][]controller.PathDirectionResult) []panelPathReading {
	var latest []panelPathReading
	positions := map[controller.PathRunDirectionSummary]int{}
	for _, run := range runs {
		for _, match := range run.Matches {
			for _, d := range results[run.ID] {
				if d.Direction != match.Direction || d.Receiver == nil || d.State != "observed" {
					continue
				}
				row := panelPathReading{match, run.ID, d.Receiver}
				if i, ok := positions[match]; !ok {
					positions[match] = len(latest)
					latest = append(latest, row)
				} else if d.Receiver.CapturedAt.After(latest[i].Reading.CapturedAt) {
					latest[i] = row
				}
			}
		}
	}
	return latest
}

func pathDirectionResult(results []controller.PathDirectionResult, direction string) controller.PathDirectionResult {
	for _, r := range results {
		if r.Direction == direction {
			return r
		}
	}
	return controller.PathDirectionResult{Direction: direction, State: "unknown"}
}

func pathRTT(us uint64) string {
	if us == 0 {
		return "—"
	}
	return fmt.Sprintf("%.3f ms", float64(us)/1000)
}

func pathJitter(ms *float64) string {
	if ms == nil {
		return "—"
	}
	return fmt.Sprintf("%.4g ms", *ms)
}

func pathLoss(m *evidence.ReceiverMeasurement) string {
	if m == nil || m.Packets == nil || *m.Packets == 0 || m.LostPackets == nil || *m.LostPackets > *m.Packets {
		return "—"
	}
	return fmt.Sprintf("%.4g%%", 100*float64(*m.LostPackets)/float64(*m.Packets))
}

type pathTrendPoint struct {
	ID   string
	US   uint64
	X, Y int
	Join bool
}
type pathTrend struct {
	controller.PathRunDirectionSummary
	Low, High uint64
	Samples   []pathTrendPoint
}

// Newest measured scope per direction on this filtered page. Keep gaps
// between attempts explicit. Horizontal position is run order, not time.
func pathLatencyHistory(runs []controller.PathRunSummary, results map[string][]controller.PathDirectionResult) []pathTrend {
	var trends []pathTrend
	for _, direction := range []string{"a_to_b", "b_to_a"} {
		var trend pathTrend
		var group string
		var reference *evidence.ReceiverMeasurement
		var prior int
		var priorComparable bool
		for i, run := range runs {
			if len(trend.Samples) == 16 {
				break
			}
			r := pathDirectionResult(results[run.ID], direction)
			if r.State != "observed" || r.Receiver == nil || r.SenderMeanRTTUS == 0 || r.RTTGroup == "" {
				continue
			}
			for _, m := range run.Matches {
				if m.Direction != direction || m.Workload != "tcp" {
					continue
				}
				if group == "" {
					group = r.RTTGroup
					reference = r.Receiver
					trend.PathRunDirectionSummary = m
					trend.Low = r.SenderMeanRTTUS
				}
				if r.RTTGroup != group || m != trend.PathRunDirectionSummary {
					continue
				}
				// Plot an incomplete receiver comparison as a standalone
				// point only. Do not infer sameness from two missing settings.
				comparison := evidence.ReceiverParameterComparison(*reference, *r.Receiver)
				if len(trend.Samples) > 0 && comparison != "matching_parameters" && comparison != "unknown_parameters" {
					continue
				}
				trend.Low = min(trend.Low, r.SenderMeanRTTUS)
				trend.High = max(trend.High, r.SenderMeanRTTUS)
				trend.Samples = append(trend.Samples, pathTrendPoint{ID: run.ID, US: r.SenderMeanRTTUS, Join: comparison == "matching_parameters" && i == prior+1 && priorComparable})
				prior = i
				priorComparable = len(trend.Samples) == 1 || comparison == "matching_parameters"
			}
		}
		if len(trend.Samples) == 0 {
			continue
		}
		slices.Reverse(trend.Samples)
		for i := range trend.Samples {
			pt := &trend.Samples[i]
			pt.X, pt.Y = 300, 45
			if len(trend.Samples) > 1 {
				pt.X = 6 + i*588/(len(trend.Samples)-1)
			}
			if trend.High > trend.Low {
				pt.Y = 78 - int(66*float64(pt.US-trend.Low)/float64(trend.High-trend.Low))
			}
		}
		trends = append(trends, trend)
	}
	return trends
}

func (p *panel) operationalPaths(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "path_runs")
	if !ok {
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if tabs, ok := values["tab"]; ok {
		if len(tabs) != 1 || tabs[0] != "schedules" {
			p.fail(w, r, v, "path.list", controller.ErrBrowseQuery)
			return
		}
		v.Ops.Form["path_tab"] = "schedules"
		values.Del("tab")
	}
	q, err := parseOperationQuery(values, err, "path_runs")
	v.Ops.Query = q
	if err != nil {
		p.fail(w, r, v, "path.list", err)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if v.Ops.Form["path_tab"] == "schedules" {
		p.fillPathScheduleList(ctx, &v)
		p.readScheduleNames(ctx, &v, nil)
		p.render(w, r, v, http.StatusOK)
		return
	}
	x, results, err := p.backup.store.PathRunResults(ctx, q)
	if err != nil {
		p.fail(w, r, v, "path.list", err)
		return
	}
	v.Ops.PathRuns = x.Items
	v.Ops.PathLatest = latestPathReadings(x.Items, results)
	v.Ops.PathResults = results
	v.Ops.PathTrends = pathLatencyHistory(x.Items, results)
	var nodeIDs []string
	for _, run := range x.Items {
		nodeIDs = append(nodeIDs, run.Sender, run.Receiver)
		for _, match := range run.Matches {
			nodeIDs = append(nodeIDs, match.Sender, match.Receiver)
		}
	}
	v.Ops.ReadComplete = true
	v.Ops.AsOf = x.AsOf
	v.Ops.Next = nextBrowse(q, x.NextCursor)
	p.fillPathScheduleList(ctx, &v)
	p.readScheduleNames(ctx, &v, nodeIDs)
	p.render(w, r, v, 200)
}

func (p *panel) readScheduleNames(ctx context.Context, v *panelPage, nodeIDs []string) {
	for _, schedule := range v.Ops.PathSchedules {
		for _, direction := range schedule.Directions {
			nodeIDs = append(nodeIDs, direction.Sender.Node, direction.Receiver.Node)
		}
	}
	// Metadata is optional presentation; retain stable IDs if unavailable.
	v.Ops.PathNodeNames, _ = p.backup.store.PathNodeNames(ctx, nodeIDs)
}

func (p *panel) operationalPathNew(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "path_new")
	if !ok {
		return
	}
	id := diagnostic.NewRequestID()
	f := v.Ops.Form
	f["run_id"], f["plan_id"], f["revision"], f["window_seconds"], f["node_a"], f["mode"] = id, id, "1", "30", r.URL.Query().Get("node"), "both"
	for _, d := range []string{"f", "r"} {
		f[d+"_port"] = "5201"
		f[d+"_protocol"] = "tcp"
		f[d+"_duration"] = "5"
		f[d+"_streams"] = "1"
		f[d+"_rate"] = "1000000"
	}
	f["f_sender_deps"] = r.URL.Query().Get("resource")
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if prior := r.URL.Query().Get("repeat"); prior != "" {
		view, err := p.backup.store.PathRun(ctx, prior)
		if err != nil {
			p.fail(w, r, v, "path.read", err)
			return
		}
		repeatPathForm(f, view.Intent)
	}
	p.pathToolStatus(ctx, v.Ops)
	p.render(w, r, v, 200)
}

type panelPathTool struct {
	Node, Name, Status string
	At                 time.Time
}

func pathToolAt(page controller.BrowsePage[protocol.NodeInventory], n protocol.NodeInventory) panelPathTool {
	row := panelPathTool{Node: n.Node, Name: panelNodeName(n), Status: "nt_tool_unknown"}
	r := n.LastRuntime
	if nodePageContact(page, n) == "recent" && r != nil && r.IPerf3Available != nil {
		row.At, row.Status = r.ReceivedAt, "nt_tool_missing"
		if *r.IPerf3Available {
			row.Status = "nt_tool_present"
		}
	}
	return row
}

// Advisory only. Use the same qualified inventory and contact clock as
// Nodes, including for endpoints entered by hand outside the suggestions.
func (p *panel) pathToolStatus(ctx context.Context, ops *panelOperations) {
	var page controller.BrowsePage[protocol.NodeInventory]
	if ops.PathPrepared == nil {
		page, _ = p.backup.store.ListNodes(ctx, controller.BrowseQuery{Limit: 25})
		ops.Nodes = page.Items
	}
	ops.PathNodeNames = make(map[string]string)
	for _, id := range []string{ops.Form["node_a"], ops.Form["node_b"]} {
		if _, seen := ops.PathNodeNames[id]; seen || !protocol.ValidID(id) {
			continue
		}
		rows := page
		if !slices.ContainsFunc(rows.Items, func(n protocol.NodeInventory) bool { return n.Node == id }) {
			rows, _ = p.backup.store.ListNodes(ctx, controller.BrowseQuery{Node: id, Limit: 1})
		}
		row := panelPathTool{Node: id, Name: id, Status: "nt_tool_unknown"}
		for _, n := range rows.Items {
			if n.Node == id {
				row = pathToolAt(rows, n)
				break
			}
		}
		ops.PathNodeNames[id] = row.Name
		ops.PathTools = append(ops.PathTools, row)
	}
}

// Repeat copies editable workload fields only. A new review resolves
// dependencies under current authority and signs a fresh run identity.
func repeatPathForm(f map[string]string, run protocol.PathRun) {
	f["repeat"] = run.ID
	f["window_seconds"] = fmt.Sprint(run.WindowSeconds)
	f["mode"] = "both"
	for _, d := range run.Directions {
		prefix, mode := "f_", "forward"
		a, b := d.Sender.Node, d.Receiver.Node
		if d.Direction == "b_to_a" {
			prefix, mode = "r_", "reverse"
			a, b = b, a
		}
		if len(run.Directions) == 1 {
			f["mode"] = mode
		}
		f["node_a"], f["node_b"] = a, b
		f[prefix+"protocol"] = d.Protocol
		f[prefix+"duration"] = fmt.Sprint(d.DurationSeconds)
		f[prefix+"port"] = fmt.Sprint(d.Port)
		f[prefix+"streams"] = fmt.Sprint(d.Streams)
		f[prefix+"rate"], f[prefix+"payload"] = "", ""
		if d.Bitrate != nil {
			f[prefix+"rate"] = fmt.Sprint(*d.Bitrate)
		}
		if d.PayloadBytes != nil {
			f[prefix+"payload"] = fmt.Sprint(*d.PayloadBytes)
		}
		if d.Service != nil {
			f[prefix+"service_entry"] = d.Service.Entry
			f[prefix+"connector_role"] = d.Service.ConnectorRole
		}
		for side, endpoint := range map[string]protocol.PathEndpoint{"sender": d.Sender, "receiver": d.Receiver} {
			key := prefix + side + "_"
			f[key+"address"], f[key+"interface"] = endpoint.Address, endpoint.Interface
			var deps []string
			for _, dep := range endpoint.Dependencies {
				deps = append(deps, dep.Resource)
			}
			f[key+"deps"] = strings.Join(deps, " ")
		}
	}
}

func (p *panel) operationalPathPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "path_new")
	if !ok {
		return
	}
	f := v.Ops.Form
	fields := []string{"repeat", "run_id", "plan_id", "revision", "window_seconds", "node_a", "node_b", "mode"}
	for _, prefix := range []string{"f", "r"} {
		for _, k := range []string{"sender_address", "receiver_address", "sender_interface", "receiver_interface", "sender_deps", "receiver_deps", "port", "protocol", "duration", "streams", "rate", "payload", "service_entry", "connector_role"} {
			fields = append(fields, prefix+"_"+k)
		}
	}
	for _, k := range fields {
		f[k] = strings.TrimSpace(r.PostForm.Get(k))
	}
	fail := func(err error) { p.fail(w, r, v, "path.preview", err) }
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if r.PostForm.Get("check_tools") == "yes" {
		p.pathToolStatus(ctx, v.Ops)
		p.render(w, r, v, http.StatusOK)
		return
	}
	run, err := parseNativePathForm(ctx, f, p.backup.store.ResolvePathDependency)
	if err != nil {
		fail(err)
		return
	}
	prepared, err := p.backup.store.PreviewPathRun(ctx, run, "panel-owner:"+p.cfg.Owner)
	if err != nil {
		fail(err)
		return
	}
	raw, _ := json.Marshal(prepared)
	v.Ops.PathPrepared = &prepared
	p.pathToolStatus(ctx, v.Ops)
	v.Ops.PreparedJSON = string(raw)
	v.Ops.Signature = operationSignature(s.ViewKey, "path-run:"+string(raw))
	p.pathScheduleSettings(&v)
	p.render(w, r, v, 200)
}

// The Web and local guide compile the same selected path draft, then
// each native owner surface prepares and submits through the Store.
func parseNativePathForm(ctx context.Context, f map[string]string, resolve func(context.Context, string, string) (protocol.ProbeDependency, error)) (protocol.PathRun, error) {
	number := func(k string, bits int) (uint64, error) {
		n, e := strconv.ParseUint(f[k], 10, bits)
		if e != nil {
			return 0, panelError("path."+k, "Invalid numeric field: "+k)
		}
		return n, nil
	}
	revision, err := number("revision", 64)
	if err != nil {
		return protocol.PathRun{}, err
	}
	window, err := number("window_seconds", 32)
	if err != nil {
		return protocol.PathRun{}, err
	}
	run := protocol.PathRun{ID: f["run_id"], PlanID: f["plan_id"], Revision: revision, WindowSeconds: uint32(window)}
	makeDirection := func(prefix, direction, sender, receiver string) (protocol.PathDirection, error) {
		d := protocol.PathDirection{Direction: direction, Protocol: f[prefix+"_protocol"]}
		if f[prefix+"_service_entry"] != "" {
			d.Service = &protocol.PathService{Entry: f[prefix+"_service_entry"], ConnectorRole: f[prefix+"_connector_role"]}
		}
		port, e := number(prefix+"_port", 16)
		if e != nil {
			return d, e
		}
		seconds, e := number(prefix+"_duration", 32)
		if e != nil {
			return d, e
		}
		streams, e := number(prefix+"_streams", 32)
		if e != nil {
			return d, e
		}
		d.Port, d.DurationSeconds, d.Streams = uint16(port), uint32(seconds), uint32(streams)
		if f[prefix+"_rate"] != "" {
			n, e := number(prefix+"_rate", 64)
			if e != nil {
				return d, e
			}
			d.Bitrate = &n
		}
		if f[prefix+"_payload"] != "" {
			n, e := number(prefix+"_payload", 32)
			if e != nil {
				return d, e
			}
			b := uint32(n)
			d.PayloadBytes = &b
		}
		for _, side := range []struct {
			name, node string
			endpoint   *protocol.PathEndpoint
		}{{"sender", sender, &d.Sender}, {"receiver", receiver, &d.Receiver}} {
			base := prefix + "_" + side.name + "_"
			*side.endpoint = protocol.PathEndpoint{Node: side.node, Address: f[base+"address"], Interface: f[base+"interface"]}
			for _, key := range strings.Fields(f[base+"deps"]) {
				dep, e := resolve(ctx, side.node, key)
				if e != nil {
					return d, e
				}
				side.endpoint.Dependencies = append(side.endpoint.Dependencies, dep)
			}
		}
		if err := d.Validate(run.WindowSeconds); err != nil {
			return d, diagnostic.Known("path.direction.validate", "validation", err)
		}
		return d, nil
	}
	switch f["mode"] {
	case "both", "forward", "reverse":
	default:
		return run, panelError("path.mode", "Select one or both directions.")
	}
	if f["mode"] != "reverse" {
		d, e := makeDirection("f", "a_to_b", f["node_a"], f["node_b"])
		if e != nil {
			return run, e
		}
		run.Directions = append(run.Directions, d)
	}
	if f["mode"] != "forward" {
		d, e := makeDirection("r", "b_to_a", f["node_b"], f["node_a"])
		if e != nil {
			return run, e
		}
		run.Directions = append(run.Directions, d)
	}
	return run, nil
}

func (p *panel) operationalPathSubmit(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "path_new")
	if !ok {
		return
	}
	raw, sig := r.PostForm.Get("prepared"), r.PostForm.Get("signature")
	var c controller.PreparedPathRun
	if !hmac.Equal([]byte(operationSignature(s.ViewKey, "path-run:"+raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &c) != nil {
		p.fail(w, r, v, "path.submit", panelError("preview.signature", "Review the path run again."))
		return
	}
	v.Ops.PathPrepared = &c
	v.Ops.PreparedJSON, v.Ops.Signature = raw, sig
	if r.PostForm.Get("confirm") != "yes" {
		p.fail(w, r, v, "path.submit", panelError("preview.confirm", "Confirm the exact selected workload."))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err := p.backup.store.SubmitPreparedPathRun(ctx, c, "panel-owner:"+p.cfg.Owner); err != nil {
		v.Ops.SubmissionOutcome = submissionOutcome(err)
		p.fail(w, r, v, "path.submit", err)
		return
	}
	p.redirect(w, r, pathPage+"/"+url.PathEscape(c.Intent.ID))
}

func (p *panel) operationalPath(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "path_detail")
	if !ok {
		return
	}
	v.Ops.DraftID = r.PathValue("id")
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.PathRun(ctx, v.Ops.DraftID)
	if err != nil {
		p.fail(w, r, v, "path.read", err)
		return
	}
	v.Ops.PathRun = &x
	v.Ops.JobFilters = jobHistory(r)
	v.Ops.AsOf = x.AsOf
	nodeIDs := pathIntentNodes(x.Intent)
	if id := r.URL.Query().Get("compare"); id != "" {
		v.Ops.Form["compare"] = id
		y, e := p.backup.store.PathRun(ctx, id)
		if e != nil {
			p.fail(w, r, v, "path.compare", e)
			return
		}
		v.Ops.PathCompare = &y
		nodeIDs = append(nodeIDs, pathIntentNodes(y.Intent)...)
	}
	v.Ops.PathNodeNames, _ = p.backup.store.PathNodeNames(ctx, nodeIDs)
	// Suggestions are optional. Preserve manual comparison outside this page.
	for _, result := range x.Directions {
		if result.Receiver == nil {
			continue
		}
		page, results, err := p.backup.store.PathRunResults(ctx, controller.BrowseQuery{Node: x.Intent.Directions[0].Sender.Node, Limit: 10})
		if err == nil {
			for _, row := range page.Items {
				if row.ID == x.Intent.ID {
					continue
				}
				for _, comparison := range pathComparisons(&x, &controller.PathRunView{Directions: results[row.ID]}) {
					if comparison.State == "matching_parameters" {
						v.Ops.PathSuggestions = append(v.Ops.PathSuggestions, row)
						break
					}
				}
			}
		}
		break
	}
	p.render(w, r, v, 200)
}

func (p *panel) operationalPathCancel(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "path_detail")
	if !ok {
		return
	}
	v.Ops.DraftID = r.PathValue("id")
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.CancelPathRun(ctx, v.Ops.DraftID)
	if err != nil {
		p.fail(w, r, v, "path.cancel", err)
		return
	}
	v.Ops.PathRun = &x
	p.redirect(w, r, pathPage+"/"+url.PathEscape(x.Intent.ID))
}

type pathComparisonRow struct {
	Direction, State string
	First, Second    *evidence.ReceiverMeasurement
}

func pathComparisons(a, b *controller.PathRunView) []pathComparisonRow {
	if a == nil || b == nil {
		return nil
	}
	out := []pathComparisonRow{}
	for _, direction := range []string{"a_to_b", "b_to_a"} {
		var x, y *controller.PathDirectionResult
		for i := range a.Directions {
			if a.Directions[i].Direction == direction {
				x = &a.Directions[i]
			}
		}
		for i := range b.Directions {
			if b.Directions[i].Direction == direction {
				y = &b.Directions[i]
			}
		}
		if x == nil && y == nil {
			continue
		}
		state := "unknown_parameters"
		if x != nil && y != nil && x.Receiver != nil && y.Receiver != nil {
			state = evidence.ReceiverParameterComparison(*x.Receiver, *y.Receiver)
		}
		row := pathComparisonRow{Direction: direction, State: state}
		if state == "matching_parameters" {
			row.First, row.Second = x.Receiver, y.Receiver
		}
		out = append(out, row)
	}
	return out
}

// Estimated application bytes, not wire cost or a traffic enforcement cap.
func pathOfferedBytes(d protocol.PathDirection) string {
	if n := d.OfferedBytes(); n != nil {
		return n.String()
	}
	return ""
}

func (p *panel) operationalNativeDiagnosis(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "diagnosis")
	if !ok {
		return
	}
	q := url.Values{}
	for _, k := range append(append([]string{}, doctorIdentityFields...), probePolicyFields...) {
		v.Ops.Form[k] = r.PostForm.Get(k)
		if v.Ops.Form[k] != "" || k == "writer_generation" {
			q.Set(k, v.Ops.Form[k])
		}
	}
	f := v.Ops.Form
	fence, err := strconv.ParseInt(f["fence"], 10, 64)
	if err != nil {
		p.fail(w, r, v, "doctor.native", panelError("fence", "Invalid selected fence."))
		return
	}
	id := r.PostForm.Get("id")
	sel := controller.InspectSelection{ID: id, Node: f["node"], Resource: f["resource"], Source: f["source"], OperationID: f["operation"], Fence: fence, Epoch: f["epoch"], WriterGeneration: f["writer_generation"]}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	q.Set("diagnosis_operation_id", id)
	v.Ops.Form["diagnosis_operation_id"] = id
	if err = p.backup.store.QueueLinkDiagnosis(ctx, sel, "panel-owner:"+p.cfg.Owner); err != nil {
		p.fail(w, r, v, "doctor.native", err)
		return
	}
	p.redirect(w, r, "/connectivity/diagnosis?"+q.Encode())
}
