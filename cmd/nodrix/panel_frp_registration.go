package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

const frpRegistrationPath = "/connectivity/diagnosis/frp"

type panelFRPChoice struct {
	Intent controller.FRPRegistrationIntent
	URL    string
}
type panelFRPRegistration struct {
	Anchor, Other     *controller.FRPRegistrationIntent
	Choices           []panelFRPChoice
	ProxyNames        []string
	Report            *controller.FRPRegistrationReport
	Next, ChooseAgain string
}

func encodeFRPSelection(sel controller.InspectSelection) string {
	sel.ID = ""
	raw, _ := json.Marshal(sel)
	return string(raw)
}
func frpSelectionURL(sel controller.InspectSelection) string {
	return frpRegistrationPath + "?" + url.Values{"anchor": {encodeFRPSelection(sel)}}.Encode()
}

func (p *panel) operationalFRPRegistration(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "frp_registration")
	if !ok {
		return
	}
	view := &panelFRPRegistration{}
	v.Ops.FRPRegistration = view
	f := v.Ops.Form
	values, err := url.ParseQuery(r.URL.RawQuery)
	fail := func(err error) { p.fail(w, r, v, "frp_registration.read", err) }
	bad := func(msg string) { fail(diagnostic.Known("frp_registration.query", "validation", errors.New(msg))) }
	if err != nil {
		bad("Invalid FRP selection query.")
		return
	}
	for _, k := range []string{"anchor", "other", "proxy", "node", "q", "cursor", "stream", "sequence", "sha256", "source_age", "receipt_age", "contact_age", "lang"} {
		if len(values[k]) > 1 {
			bad("Select a single value for each FRP query field.")
			return
		}
		f[k] = values.Get(k)
		values.Del(k)
	}
	if len(values) != 0 {
		bad("Unknown FRP query field.")
		return
	}
	var anchor, other controller.InspectSelection
	if json.Unmarshal([]byte(f["anchor"]), &anchor) != nil {
		bad("Select an exact FRP record from Connectivity.")
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	store := p.backup.store
	a, err := store.ReadFRPRegistrationIntent(ctx, anchor)
	if err != nil {
		fail(err)
		return
	}
	view.Anchor = &a
	f["anchor"] = encodeFRPSelection(a.Selection)
	view.ChooseAgain = frpSelectionURL(a.Selection)
	ages := url.Values{}
	for _, k := range []string{"source_age", "receipt_age", "contact_age"} {
		if f[k] != "" {
			ages.Set(k, f[k])
		}
	}
	policy, err := p.backup.store.ParseDiscoveryPolicy(ages.Encode())
	if err != nil {
		bad("Invalid advisory age window.")
		return
	}
	setProbePolicy(f, policy)
	if f["other"] == "" {
		browse, err := store.ListResources(ctx, controller.BrowseQuery{Engine: "frp", Node: f["node"], Search: f["q"], Cursor: f["cursor"], Limit: 25})
		if err != nil {
			fail(err)
			return
		}
		for _, row := range browse.Items {
			for _, record := range []struct {
				source   string
				snapshot *controller.ResourceSnapshot
			}{{"central", row.CentralDesired}, {"returned", row.ReturnedState}} {
				if record.snapshot == nil {
					continue
				}
				sel := controller.InspectSelection{Node: row.Node, Resource: row.Resource, Source: record.source, OperationID: record.snapshot.OperationID, Fence: row.Fence, Epoch: browse.Epoch, WriterGeneration: browse.WriterGeneration}
				if sel == a.Selection {
					continue
				}
				intent, err := store.ReadFRPRegistrationIntent(ctx, sel)
				if err != nil {
					fail(err)
					return
				}
				if intent.Expectation.FRPRole == a.Expectation.FRPRole {
					continue
				}
				q := url.Values{"anchor": {f["anchor"]}, "other": {encodeFRPSelection(intent.Selection)}, "source_age": {f["source_age"]}, "receipt_age": {f["receipt_age"]}, "contact_age": {f["contact_age"]}}
				view.Choices = append(view.Choices, panelFRPChoice{Intent: intent, URL: frpRegistrationPath + "?" + q.Encode()})
			}
		}
		if browse.NextCursor != "" {
			q := url.Values{"anchor": {f["anchor"]}, "node": {f["node"]}, "q": {f["q"]}, "cursor": {browse.NextCursor}, "source_age": {f["source_age"]}, "receipt_age": {f["receipt_age"]}, "contact_age": {f["contact_age"]}}
			view.Next = frpRegistrationPath + "?" + q.Encode()
		}
		v.Ops.ReadComplete = true
		p.render(w, r, v, 200)
		return
	}
	if json.Unmarshal([]byte(f["other"]), &other) != nil {
		bad("Select an exact counterpart record.")
		return
	}
	b, err := store.ReadFRPRegistrationIntent(ctx, other)
	if err != nil {
		fail(err)
		return
	}
	view.Other = &b
	f["other"] = encodeFRPSelection(b.Selection)
	server, client := a, b
	if a.Expectation.FRPRole == "client" {
		server, client = b, a
	}
	if server.Expectation.FRPRole != "server" || client.Expectation.FRPRole != "client" {
		bad("Select one FRP server and one client.")
		return
	}
	view.ProxyNames = client.ProxyNames
	if f["proxy"] == "" {
		if f["stream"] != "" || f["sequence"] != "" || f["sha256"] != "" {
			bad("Select the client proxy for the historical observation.")
			return
		}
		p.render(w, r, v, 200)
		return
	}
	query := controller.FRPRegistrationQuery{Server: server.Selection, Client: client.Selection, Proxy: f["proxy"], Policy: &policy}
	if f["stream"] != "" || f["sequence"] != "" || f["sha256"] != "" {
		n, err := strconv.ParseInt(f["sequence"], 10, 64)
		if err != nil {
			bad("Select the exact historical stream, sequence and SHA256.")
			return
		}
		query.Observation = &controller.SourceObservationQuery{Node: server.Selection.Node, Epoch: server.Selection.Epoch, Resource: server.Selection.Resource, Stream: f["stream"], Sequence: n, PayloadSHA256: f["sha256"]}
	}
	result, err := store.ReadFRPRegistration(ctx, query)
	if err != nil {
		fail(err)
		return
	}
	view.Report = &result
	v.Ops.ReadComplete = true
	p.render(w, r, v, 200)
}
