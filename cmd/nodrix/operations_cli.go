package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

type opsOptions struct {
	rollup, maxGap                                                                             string
	address, replacement                                                                       string
	group, serviceRevision                                                                     string
	runID                                                                                      string
	socket, node, resource, engine, state, search, cursor, id, from, until, stream, basis      string
	sourceGroup, targetGroup, probeKind, sourceNetwork, targetNetwork                          string
	sourceAge, receiptAge, contactAge                                                          string
	policyID, policyRevision, incidentDomain, afterSequence, channel, afterAttempt, incidentID string
	limit                                                                                      int64
	timeout                                                                                    time.Duration
}

func (o opsOptions) request(action string) (string, string, error) {
	q := url.Values{}
	add := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	get := func(path string) (string, string, error) {
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		return http.MethodGet, path, nil
	}
	list := func() {
		add("q", o.search)
		add("cursor", o.cursor)
		if o.limit > 0 {
			q.Set("limit", fmt.Sprint(o.limit))
		}
	}
	node := url.PathEscape(o.node)
	required := func(v string) bool { return v != "" }
	switch action {
	case "access-list":
		if o.limit > 0 {
			q.Set("limit", fmt.Sprint(o.limit))
		}
		add("cursor", o.cursor)
		return get("/v1/access/clients")
	case "human-accounts", "human-connections":
		if o.limit > 0 {
			q.Set("limit", fmt.Sprint(o.limit))
		}
		add("cursor", o.cursor)
		if action == "human-accounts" {
			return get("/v1/access/accounts")
		}
		if required(o.id) {
			return get("/v1/access/accounts/" + url.PathEscape(o.id) + "/connections")
		}
	case "human-account":
		if required(o.id) {
			return get("/v1/access/accounts/" + url.PathEscape(o.id))
		}
	case "human-account-save":
		return http.MethodPost, "/v1/access/accounts/save", nil
	case "human-connection-save":
		return http.MethodPost, "/v1/access/connections/save", nil
	case "access-client":
		if required(o.id) {
			return get("/v1/access/clients/" + url.PathEscape(o.id))
		}
	case "access-save", "access-revoke":
		return http.MethodPost, "/v1/access/" + strings.TrimPrefix(action, "access-"), nil
	case "overview":
		return get("/v1/overview")
	case "nodes":
		list()
		add("group", o.group)
		return get("/v1/nodes")
	case "node":
		if required(o.node) {
			return get("/v1/nodes/" + node + "/inventory")
		}
	case "address-review":
		if required(o.node) && required(o.address) {
			add("address", o.address)
			add("replacement", o.replacement)
			add("cursor", o.cursor)
			if o.limit > 0 {
				q.Set("limit", fmt.Sprint(o.limit))
			}
			return get("/v1/nodes/" + node + "/address-review")
		}
	case "node-metadata-save":
		return http.MethodPost, "/v1/nodes/metadata", nil
	case "services":
		list()
		return get("/v1/services")
	case "service":
		if required(o.id) {
			add("revision", o.serviceRevision)
			return get("/v1/services/" + url.PathEscape(o.id))
		}
	case "service-save":
		return http.MethodPost, "/v1/services/save", nil
	case "resources", "connection-credential-references":
		list()
		add("node", o.node)
		add("engine", o.engine)
		return get("/v1/" + action)
	case "jobs":
		list()
		add("node", o.node)
		add("state", o.state)
		return get("/v1/jobs")
	case "cancel-measurement":
		if required(o.id) {
			return http.MethodPost, "/v1/jobs/" + url.PathEscape(o.id) + "/cancel-measurement", nil
		}
	case "job":
		if required(o.id) {
			return get("/v1/jobs/" + url.PathEscape(o.id))
		}
	case "authority":
		if required(o.node) && required(o.resource) {
			add("node", o.node)
			add("resource", o.resource)
			return get("/v1/authority")
		}
	case "probe-definitions":
		list()
		add("node", o.node)
		return get("/v1/monitoring/probe-definitions")
	case "probe-definition":
		if required(o.node) && required(o.id) {
			return get("/v1/nodes/" + node + "/probe-definitions/" + url.PathEscape(o.id))
		}
	case "probes", "probe", "probe-health":
		add("source_age", o.sourceAge)
		add("receipt_age", o.receiptAge)
		add("contact_age", o.contactAge)
		if action == "probes" {
			add("source_group", o.sourceGroup)
			add("target_group", o.targetGroup)
			add("kind", o.probeKind)
			add("source_network", o.sourceNetwork)
			add("target_network", o.targetNetwork)
			add("node", o.node)
			add("id", o.id)
			add("cursor", o.cursor)
			if o.limit > 0 {
				q.Set("limit", fmt.Sprint(o.limit))
			}
			return get("/v1/monitoring/probes")
		}
		if required(o.node) && required(o.id) {
			path := "/v1/nodes/" + node + "/probes/" + url.PathEscape(o.id)
			if action == "probe-health" {
				path += "/health"
			}
			return get(path)
		}
	case "path-runs":
		list()
		add("node", o.node)
		return get("/v1/path-runs")
	case "path-run":
		if required(o.id) {
			return get("/v1/path-runs/" + url.PathEscape(o.id))
		}
	case "route-plan":
		if required(o.id) {
			add("run_id", o.runID)
			return get("/v1/route-plans/" + url.PathEscape(o.id))
		}
	case "route-plan-prepare":
		return http.MethodPost, "/v1/route-plans", nil
	case "route-plan-cancel":
		if required(o.id) {
			return http.MethodPost, "/v1/route-plans/" + url.PathEscape(o.id) + "/cancel", nil
		}
	case "route-plan-submit":
		return http.MethodPost, "/v1/route-plans/submit", nil
	case "path-rank":
		return http.MethodPost, "/v1/path-rank", nil
	case "path-submit":
		return http.MethodPost, "/v1/path-runs", nil
	case "path-preview":
		return http.MethodPost, "/v1/path-runs/preview", nil
	case "path-submit-prepared":
		return http.MethodPost, "/v1/path-runs/submit", nil
	case "path-dependency":
		if required(o.node) && required(o.resource) {
			add("node", o.node)
			add("resource", o.resource)
			return get("/v1/path-dependency")
		}
	case "path-cancel":
		if required(o.id) {
			return http.MethodPost, "/v1/path-runs/" + url.PathEscape(o.id) + "/cancel", nil
		}
	case "incidents", "incident-transitions":
		add("policy", o.policyID)
		add("revision", o.policyRevision)
		if o.limit > 0 {
			q.Set("limit", fmt.Sprint(o.limit))
		}
		if action == "incidents" {
			add("node", o.node)
			add("resource", o.resource)
			add("cursor", o.cursor)
			return get("/v1/monitoring/incidents")
		}
		if required(o.policyID) && required(o.policyRevision) && required(o.incidentDomain) {
			add("domain", o.incidentDomain)
			add("after_sequence", o.afterSequence)
			return get("/v1/monitoring/incident-transitions")
		}
	case "alert-configuration":
		return get("/v1/monitoring/alert-configuration")
	case "alert-deliveries":
		add("channel", o.channel)
		add("incident", o.incidentID)
		add("policy", o.policyID)
		add("revision", o.policyRevision)
		add("state", o.state)
		add("cursor", o.cursor)
		if o.limit > 0 {
			q.Set("limit", fmt.Sprint(o.limit))
		}
		return get("/v1/monitoring/alert-deliveries")
	case "alert-delivery":
		if required(o.id) {
			add("after_attempt", o.afterAttempt)
			if o.limit > 0 {
				q.Set("limit", fmt.Sprint(o.limit))
			}
			return get("/v1/monitoring/alert-deliveries/" + url.PathEscape(o.id))
		}
	case "alert-resolve":
		if required(o.id) {
			return http.MethodPost, "/v1/monitoring/alert-deliveries/" + url.PathEscape(o.id) + "/resolve", nil
		}
	case "alert-test":
		return http.MethodPost, "/v1/monitoring/alert-test", nil
	case "probe-health-set":
		return http.MethodPost, "/v1/monitoring/probe-health-set", nil
	case "probe-health-evaluate":
		return http.MethodPost, "/v1/monitoring/probe-health/evaluate", nil
	case "incident-reconcile":
		return http.MethodPost, "/v1/monitoring/incidents/reconcile", nil
	case "frp-registration":
		return http.MethodPost, "/v1/monitoring/frp-registration", nil
	case "diagnosis":
		return http.MethodPost, "/v1/monitoring/diagnosis", nil
	case "capabilities":
		if required(o.node) {
			add("source_age", o.sourceAge)
			add("receipt_age", o.receiptAge)
			add("contact_age", o.contactAge)
			return get("/v1/nodes/" + node + "/capabilities")
		}
	case "local-probe-definition":
		if required(o.id) {
			return get("/v1/probes/" + url.PathEscape(o.id) + "/definition")
		}
	case "local-probe":
		if required(o.id) {
			return http.MethodPost, "/v1/probes/" + url.PathEscape(o.id) + "/measure", nil
		}
	case "local-capabilities":
		return get("/v1/capabilities")
	case "streams", "history", "capacity":
		if required(o.node) {
			add("cursor", o.cursor)
			if o.limit > 0 {
				q.Set("limit", fmt.Sprint(o.limit))
			}
			if action != "streams" {
				add("from", o.from)
				add("until", o.until)
			}
			if action == "history" {
				add("resource", o.resource)
				add("stream", o.stream)
				add("basis", o.basis)
				add("rollup", o.rollup)
				add("max_gap", o.maxGap)
			}
			return get("/v1/nodes/" + node + "/telemetry/" + action)
		}
	case "handoff-prepare":
		return http.MethodPost, "/v1/protected-handoffs", nil
	case "handoff-status":
		if required(o.id) {
			return get("/v1/protected-handoffs/" + url.PathEscape(o.id))
		}
	case "handoff-cancel":
		if required(o.id) {
			return http.MethodPost, "/v1/protected-handoffs/" + url.PathEscape(o.id) + "/cancel", nil
		}
	case "handoff-source":
		return http.MethodPost, "/v1/protected-handoffs/source", nil
	case "handoff-local-status":
		if required(o.id) {
			return get("/v1/protected-handoffs/local/" + url.PathEscape(o.id))
		}
	case "agent-update":
		return http.MethodPost, "/v1/agent-updates", nil
	case "agent-update-status":
		if required(o.id) {
			return get("/v1/agent-updates/" + url.PathEscape(o.id))
		}
	case "register":
		return http.MethodPost, "/v1/nodes/register", nil
	case "revoke":
		if required(o.node) {
			return http.MethodPost, "/v1/nodes/" + node + "/revoke", nil
		}
	case "creation-preview", "creation-confirm", "creation-pair-preview", "creation-correction-preview", "creation-evidence":
		return http.MethodPost, "/v1/creation-plans/" + strings.TrimPrefix(action, "creation-"), nil
	case "connections":
		list()
		add("node", o.node)
		add("state", o.state)
		return get("/v1/connections")
	case "connection-save", "connection-detail", "connection-suggest", "connection-retirement-preview", "connection-retirement-confirm", "connection-delete-preview", "connection-delete-confirm":
		return http.MethodPost, "/v1/connections/" + strings.TrimPrefix(action, "connection-"), nil
	case "configuration-preview":
		return http.MethodPost, "/v1/configuration/preview", nil
	case "instance-lifecycle-preview":
		return http.MethodPost, "/v1/instance-lifecycle/preview", nil
	case "creation-pairs":
		list()
		add("node", o.node)
		return get("/v1/creation-plans")
	case "creation-status":
		if required(o.id) {
			return get("/v1/creation-plans/" + url.PathEscape(o.id))
		}
	case "preview", "submit":
		return http.MethodPost, "/v1/operations/" + action, nil
	case "enqueue":
		return http.MethodPost, "/v1/jobs", nil
	case "inspect":
		return http.MethodPost, "/v1/resources/inspect", nil
	case "local-operation":
		return http.MethodPost, "/v1/operations", nil
	case "local-operation-selected":
		return http.MethodPost, "/v1/operations/selected", nil
	case "local-resource":
		if required(o.resource) {
			add("key", o.resource)
			return get("/v1/resources")
		}
	}
	return "", "", errors.New("unknown operation or required identity missing; see nodrix ops -help")
}

func runOpsCommand(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) error {
	f := flag.NewFlagSet("ops", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var o opsOptions
	f.StringVar(&o.socket, "socket", "", "absolute Controller or Agent owner socket")
	f.StringVar(&o.node, "node", "", "node ID")
	f.StringVar(&o.address, "address", "", "literal host or IP to review")
	f.StringVar(&o.replacement, "replacement", "", "optional proposed host or IP")
	f.StringVar(&o.resource, "resource", "", "exact resource key")
	f.StringVar(&o.engine, "engine", "", "native engine")
	f.StringVar(&o.state, "state", "", "job state or connection filter (active/retired/all)")
	f.StringVar(&o.search, "q", "", "identity search")
	f.StringVar(&o.group, "group", "", "node group ID")
	f.StringVar(&o.serviceRevision, "service-revision", "", "exact historical service revision")
	f.StringVar(&o.cursor, "cursor", "", "continuation cursor")
	f.StringVar(&o.id, "id", "", "operation ID")
	f.StringVar(&o.runID, "run-id", "", "optional exact route plan verification workload ID")
	f.StringVar(&o.from, "from", "", "RFC3339 inclusive start")
	f.StringVar(&o.until, "until", "", "RFC3339 exclusive end")
	f.StringVar(&o.stream, "stream", "", "telemetry stream")
	f.StringVar(&o.rollup, "rollup", "", "history: hour for scoped hourly summaries")
	f.StringVar(&o.maxGap, "max-gap", "", "history rollup: maximum interval qualifying consecutive samples")
	f.StringVar(&o.basis, "basis", "", "received or observed")
	f.StringVar(&o.sourceGroup, "source-group", "", "retained source group")
	f.StringVar(&o.targetGroup, "target-group", "", "retained target group")
	f.StringVar(&o.probeKind, "probe-kind", "", "retained probe protocol")
	f.StringVar(&o.sourceNetwork, "source-network", "", "retained source network")
	f.StringVar(&o.targetNetwork, "target-network", "", "retained target network")
	f.StringVar(&o.sourceAge, "source-age", "", "capability source freshness window (duration)")
	f.StringVar(&o.receiptAge, "receipt-age", "", "capability receipt freshness window (duration)")
	f.StringVar(&o.contactAge, "contact-age", "", "management contact freshness window (duration)")
	f.StringVar(&o.policyID, "policy", "", "incident policy ID")
	f.StringVar(&o.policyRevision, "revision", "", "incident policy revision")
	f.StringVar(&o.incidentDomain, "domain", "", "incident native domain digest")
	f.StringVar(&o.afterSequence, "after-sequence", "", "incident transition continuation sequence")
	f.StringVar(&o.channel, "channel", "", "notification channel ID")
	f.StringVar(&o.afterAttempt, "after-attempt", "", "notification attempt continuation sequence")
	f.StringVar(&o.incidentID, "incident", "", "notification incident ID")
	f.Int64Var(&o.limit, "limit", 0, "page size (default: server choice)")
	f.DurationVar(&o.timeout, "timeout", 0, "optional request deadline (0: caller cancellation)")
	f.Usage = func() {
		f.SetOutput(stderr)
		defer f.SetOutput(io.Discard)
		fmt.Fprintln(stderr, "Usage: nodrix ops -socket /absolute/socket [options] ACTION\nRead: handoff-status handoff-local-status connections creation-pairs creation-status access-list access-client human-accounts human-account human-connections agent-update-status overview nodes node address-review services service resources connection-credential-references jobs job authority streams history capacity capabilities probes probe probe-health incidents incident-transitions alert-configuration alert-deliveries alert-delivery probe-definitions probe-definition path-runs path-run path-dependency route-plan local-capabilities local-resource local-probe-definition\nJSON on stdin: handoff-prepare handoff-source connection-suggest connection-detail connection-save connection-retirement-preview connection-retirement-confirm connection-delete-preview connection-delete-confirm instance-lifecycle-preview configuration-preview creation-correction-preview creation-evidence creation-pair-preview creation-preview creation-confirm node-metadata-save service-save access-save access-revoke human-account-save human-connection-save agent-update register preview submit enqueue inspect diagnosis frp-registration probe-health-set probe-health-evaluate incident-reconcile alert-test alert-resolve path-submit path-preview path-submit-prepared path-rank route-plan-prepare route-plan-submit local-operation local-operation-selected\nActive local measurement: local-probe - use -id before action\nCancel requested central transfer/measurement/run: handoff-cancel cancel-measurement, path-cancel or route-plan-cancel - use -id before action\nRevoke selected node: revoke - use -node before action")
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return diagnostic.WithDetail("ops.arguments", "validation", "invalid CLI arguments; see nodrix ops -help", err)
	}
	if f.NArg() != 1 || !filepath.IsAbs(o.socket) || o.limit < 0 || o.timeout < 0 {
		f.Usage()
		return diagnostic.Known("ops.arguments", "validation", errors.New("select an absolute socket, valid options and one action"))
	}
	action := f.Arg(0)
	method, path, err := o.request(action)
	if err != nil {
		return diagnostic.Known("ops.arguments", "validation", err)
	}
	var body io.Reader
	if method == http.MethodPost && action != "revoke" && action != "local-probe" && action != "cancel-measurement" && action != "path-cancel" && action != "route-plan-cancel" {
		// Validate framing before contacting the local service. Native typed
		// validation, authority, receipt and peer UID checks remain server-side.
		var raw json.RawMessage
		if err = localapi.DecodeDocument(in, &raw, false); err != nil {
			var readFailure *localapi.BodyReadError
			if errors.As(err, &readFailure) {
				cause := diagnostic.Wrap("ops.stdin", err)
				if diagnostic.Describe(cause).Class != "internal_error" {
					return cause
				}
				return diagnostic.WithDetail("ops.stdin", "request_read", "stdin read failed; request not submitted", err)
			}
			if errors.Is(err, localapi.ErrMultipleDocuments) {
				return diagnostic.Known("ops.stdin", "validation", err)
			}
			return diagnostic.WithDetail("ops.stdin", "validation", "read one complete valid JSON operation from stdin", err)
		}
		body = strings.NewReader(string(raw))
	}
	if o.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	}
	return runOpsRequest(ctx, o.socket, action, method, path, body, out)
}

// Shared selected local socket transport and structured response
// handling; no alternate executor or authorization path.
func runOpsRequest(ctx context.Context, socket, action, method, path string, body io.Reader, out io.Writer) error {
	transport := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(c, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, method, "http://nodrix"+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	mutating := method == http.MethodPost && action != "preview" && action != "creation-preview" && action != "creation-pair-preview" && action != "creation-correction-preview" && action != "creation-evidence" && action != "connection-detail" && action != "connection-suggest" && action != "instance-lifecycle-preview" && action != "configuration-preview" && action != "local-probe" && action != "diagnosis" && action != "frp-registration" && action != "probe-health-set" && action != "path-rank" && action != "path-preview"
	resp, err := client.Do(req)
	if err != nil {
		return newOpsFailure("ops.transport", err, 0, "", mutating, "")
	}
	defer resp.Body.Close()
	requestID := resp.Header.Get(diagnostic.RequestIDHeader)
	if !diagnostic.ValidRequestID(requestID) {
		requestID = ""
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readOpsFailure(resp, out, requestID, mutating, action)
	}
	if _, err = io.Copy(out, resp.Body); err != nil {
		return newOpsFailure("ops.response_read", err, resp.StatusCode, requestID, mutating, "")
	}
	return nil
}
