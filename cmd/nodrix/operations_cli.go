package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
)

type opsOptions struct {
	rollup, maxGap                                                                             string
	address, replacement                                                                       string
	filters                                                                                    url.Values
	serviceRevision                                                                            string
	runID                                                                                      string
	socket, node, resource, state, cursor, id, from, until, stream, basis                      string
	sourceGroup, targetGroup, probeKind, sourceNetwork, targetNetwork                          string
	sourceAge, receiptAge, contactAge                                                          string
	policyID, policyRevision, incidentDomain, afterSequence, channel, afterAttempt, incidentID string
	limit                                                                                      int64
	timeout                                                                                    time.Duration
}

// The route and its input and outcome contract also drive ops -help.
// A POST may be a read-only query, and a mutation need not consume stdin.
type opsKind struct {
	method              string
	jsonInput, mutating bool
}

var (
	opsGet     = opsKind{method: http.MethodGet}
	opsQuery   = opsKind{method: http.MethodPost, jsonInput: true}
	opsSubmit  = opsKind{method: http.MethodPost, jsonInput: true, mutating: true}
	opsCancel  = opsKind{method: http.MethodPost, mutating: true}
	opsMeasure = opsKind{method: http.MethodPost}
)

type opsCommand struct {
	kind opsKind
	path string
}

var opsCommands = map[string]opsCommand{
	"access-list":                      {opsGet, "/v1/access/clients"},
	"human-accounts":                   {opsGet, "/v1/access/accounts"},
	"human-connections":                {opsGet, "/v1/access/accounts/{id}/connections"},
	"human-account":                    {opsGet, "/v1/access/accounts/{id}"},
	"human-account-save":               {opsSubmit, "/v1/access/accounts/save"},
	"human-connection-save":            {opsSubmit, "/v1/access/connections/save"},
	"access-client":                    {opsGet, "/v1/access/clients/{id}"},
	"access-save":                      {opsSubmit, "/v1/access/save"},
	"access-revoke":                    {opsSubmit, "/v1/access/revoke"},
	"overview":                         {opsGet, "/v1/overview"},
	"nodes":                            {opsGet, "/v1/nodes"},
	"node":                             {opsGet, "/v1/nodes/{node}/inventory"},
	"address-review":                   {opsGet, "/v1/nodes/{node}/address-review"},
	"node-metadata-save":               {opsSubmit, "/v1/nodes/metadata"},
	"services":                         {opsGet, "/v1/services"},
	"service":                          {opsGet, "/v1/services/{id}"},
	"service-save":                     {opsSubmit, "/v1/services/save"},
	"resources":                        {opsGet, "/v1/resources"},
	"connection-credential-references": {opsGet, "/v1/connection-credential-references"},
	"jobs":                             {opsGet, "/v1/jobs"},
	"cancel-measurement":               {opsCancel, "/v1/jobs/{id}/cancel-measurement"},
	"job":                              {opsGet, "/v1/jobs/{id}"},
	"authority":                        {opsGet, "/v1/authority"},
	"probe-definitions":                {opsGet, "/v1/monitoring/probe-definitions"},
	"probe-definition":                 {opsGet, "/v1/nodes/{node}/probe-definitions/{id}"},
	"probes":                           {opsGet, "/v1/monitoring/probes"},
	"probe":                            {opsGet, "/v1/nodes/{node}/probes/{id}"},
	"probe-health":                     {opsGet, "/v1/nodes/{node}/probes/{id}/health"},
	"path-runs":                        {opsGet, "/v1/path-runs"},
	"path-run":                         {opsGet, "/v1/path-runs/{id}"},
	"route-plan":                       {opsGet, "/v1/route-plans/{id}"},
	"route-plan-prepare":               {opsSubmit, "/v1/route-plans"},
	"route-plan-cancel":                {opsCancel, "/v1/route-plans/{id}/cancel"},
	"route-plan-submit":                {opsSubmit, "/v1/route-plans/submit"},
	"tunnel-quality":                   {opsQuery, "/v1/tunnel-quality"},
	"path-rank":                        {opsQuery, "/v1/path-rank"},
	"path-submit":                      {opsSubmit, "/v1/path-runs"},
	"path-preview":                     {opsQuery, "/v1/path-runs/preview"},
	"path-submit-prepared":             {opsSubmit, "/v1/path-runs/submit"},
	"path-dependency":                  {opsGet, "/v1/path-dependency"},
	"path-cancel":                      {opsCancel, "/v1/path-runs/{id}/cancel"},
	"incidents":                        {opsGet, "/v1/monitoring/incidents"},
	"incident-transitions":             {opsGet, "/v1/monitoring/incident-transitions"},
	"alert-configuration":              {opsGet, "/v1/monitoring/alert-configuration"},
	"alert-deliveries":                 {opsGet, "/v1/monitoring/alert-deliveries"},
	"alert-delivery":                   {opsGet, "/v1/monitoring/alert-deliveries/{id}"},
	"alert-resolve":                    {opsSubmit, "/v1/monitoring/alert-deliveries/{id}/resolve"},
	"alert-test":                       {opsSubmit, "/v1/monitoring/alert-test"},
	"probe-health-set":                 {opsQuery, "/v1/monitoring/probe-health-set"},
	"probe-health-evaluate":            {opsSubmit, "/v1/monitoring/probe-health/evaluate"},
	"incident-reconcile":               {opsSubmit, "/v1/monitoring/incidents/reconcile"},
	"frp-registration":                 {opsQuery, "/v1/monitoring/frp-registration"},
	"diagnosis":                        {opsQuery, "/v1/monitoring/diagnosis"},
	"capabilities":                     {opsGet, "/v1/nodes/{node}/capabilities"},
	"local-probe-definition":           {opsGet, "/v1/probes/{id}/definition"},
	"local-probe":                      {opsMeasure, "/v1/probes/{id}/measure"},
	"local-capabilities":               {opsGet, "/v1/capabilities"},
	"streams":                          {opsGet, "/v1/nodes/{node}/telemetry/streams"},
	"history":                          {opsGet, "/v1/nodes/{node}/telemetry/history"},
	"capacity":                         {opsGet, "/v1/nodes/{node}/telemetry/capacity"},
	"handoff-prepare":                  {opsSubmit, "/v1/protected-handoffs"},
	"handoff-status":                   {opsGet, "/v1/protected-handoffs/{id}"},
	"handoff-cancel":                   {opsCancel, "/v1/protected-handoffs/{id}/cancel"},
	"handoff-source":                   {opsSubmit, "/v1/protected-handoffs/source"},
	"handoff-local-status":             {opsGet, "/v1/protected-handoffs/local/{id}"},
	"agent-update":                     {opsSubmit, "/v1/agent-updates"},
	"agent-update-status":              {opsGet, "/v1/agent-updates/{id}"},
	"register":                         {opsSubmit, "/v1/nodes/register"},
	"revoke":                           {opsCancel, "/v1/nodes/{node}/revoke"},
	"creation-preview":                 {opsQuery, "/v1/creation-plans/preview"},
	"creation-confirm":                 {opsSubmit, "/v1/creation-plans/confirm"},
	"creation-pair-preview":            {opsQuery, "/v1/creation-plans/pair-preview"},
	"creation-correction-preview":      {opsQuery, "/v1/creation-plans/correction-preview"},
	"creation-evidence":                {opsQuery, "/v1/creation-plans/evidence"},
	"connections":                      {opsGet, "/v1/connections"},
	"automatic-checks":                 {opsGet, "/v1/automatic-checks"},
	"automatic-checks-save":            {opsSubmit, "/v1/automatic-checks"},
	"external-check":                   {opsSubmit, "/v1/connections/external-check"},
	"connection-save":                  {opsSubmit, "/v1/connections/save"},
	"connection-detail":                {opsQuery, "/v1/connections/detail"},
	"connection-suggest":               {opsQuery, "/v1/connections/suggest"},
	"connection-retirement-preview":    {opsQuery, "/v1/connections/retirement-preview"},
	"connection-retirement-confirm":    {opsSubmit, "/v1/connections/retirement-confirm"},
	"connection-delete-preview":        {opsQuery, "/v1/connections/delete-preview"},
	"connection-delete-confirm":        {opsSubmit, "/v1/connections/delete-confirm"},
	"configuration-preview":            {opsQuery, "/v1/configuration/preview"},
	"instance-lifecycle-preview":       {opsQuery, "/v1/instance-lifecycle/preview"},
	"creation-pairs":                   {opsGet, "/v1/creation-plans"},
	"creation-status":                  {opsGet, "/v1/creation-plans/{id}"},
	"preview":                          {opsQuery, "/v1/operations/preview"},
	"submit":                           {opsSubmit, "/v1/operations/submit"},
	"enqueue":                          {opsSubmit, "/v1/jobs"},
	"inspect":                          {opsSubmit, "/v1/resources/inspect"},
	"local-operation":                  {opsSubmit, "/v1/operations"},
	"local-operation-selected":         {opsSubmit, "/v1/operations/selected"},
	"local-resource":                   {opsGet, "/v1/resources"},
}

func printOpsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: nodrix ops -socket /absolute/socket [options] ACTION")
	fmt.Fprintln(w, "Put flags before ACTION. Examples:")
	fmt.Fprintln(w, "  nodrix ops -socket /run/nodrix-controller/api.sock -limit 10 nodes")
	fmt.Fprintln(w, "  nodrix ops -socket /run/nodrix-agent/api.sock local-capabilities")
	var reads, inputs, measures, cancels, revokes []string
	for action, cmd := range opsCommands {
		switch {
		case cmd.kind.jsonInput:
			inputs = append(inputs, action)
		case cmd.kind.method == http.MethodGet:
			reads = append(reads, action)
		case !cmd.kind.mutating:
			measures = append(measures, action)
		case strings.Contains(cmd.path, "{node}"):
			revokes = append(revokes, action)
		default:
			cancels = append(cancels, action)
		}
	}
	names := func(actions []string) string {
		slices.Sort(actions)
		var b strings.Builder
		for _, name := range actions {
			b.WriteString("\n  " + name)
			path := opsCommands[name].path
			if strings.Contains(path, "{node}") {
				b.WriteString("  (-node)")
			}
			if strings.Contains(path, "{id}") {
				b.WriteString("  (-id)")
			}
			if fields := controller.BrowseFields(opsListKind(name)); len(fields) > 0 {
				for i, key := range fields {
					fields[i] = "-" + opsFilterFlag(key)
				}
				b.WriteString("  [" + strings.Join(fields, " ") + "]")
			}
			switch name {
			case "address-review":
				b.WriteString("  (-address)")
			case "authority", "path-dependency":
				b.WriteString("  (-node -resource)")
			case "local-resource":
				b.WriteString("  (-resource)")
			case "incident-transitions":
				b.WriteString("  (-policy -revision -domain)")
			}
		}
		return b.String()
	}
	fmt.Fprintln(w, "Read:", names(reads))
	fmt.Fprintln(w, "JSON on stdin:", names(inputs))
	fmt.Fprintln(w, "Active local measurement:", names(measures), "- use -id before action")
	fmt.Fprintln(w, "Cancel requested central transfer/measurement/run:", names(cancels), "- use -id before action")
	fmt.Fprintln(w, "Revoke selected node:", names(revokes), "- use -node before action")
}

func opsListKind(action string) string {
	if action == "connection-credential-references" {
		return "resources"
	}
	return strings.ReplaceAll(action, "-", "_")
}

func opsFilterFlag(key string) string {
	if key == "since" {
		return "from"
	}
	return key
}

// Use only explicitly supplied flags. Unknown filters must not broaden a
// request silently. Keep the existing -from spelling for the since field.
func opsListFilters(action string, f *flag.FlagSet) (url.Values, error) {
	kind := opsListKind(action)
	fields := controller.BrowseFields(kind)
	if fields == nil {
		return nil, nil
	}
	values := url.Values{}
	var err error
	f.Visit(func(flag *flag.Flag) {
		if err != nil || flag.Name == "socket" || flag.Name == "timeout" {
			return
		}
		for _, key := range fields {
			if flag.Name != opsFilterFlag(key) {
				continue
			}
			value := flag.Value.String()
			if key != "limit" || value != "0" {
				values.Set(key, value)
			}
			return
		}
		err = fmt.Errorf("-%s is not a filter for %s; see nodrix ops -help", flag.Name, action)
	})
	if err != nil {
		return nil, err
	}
	if _, err := controller.ParseBrowseQuery(kind, values.Encode()); err != nil {
		return nil, fmt.Errorf("invalid %s filter; see nodrix ops -help", action)
	}
	return values, nil
}

func (o opsOptions) request(action string) (string, string, error) {
	cmd, ok := opsCommands[action]
	path := cmd.path
	if !ok {
		return "", "", errors.New("unknown operation; see nodrix ops -help")
	}
	if strings.Contains(path, "{node}") && o.node == "" {
		return "", "", errors.New("supply -node before the action")
	}
	if strings.Contains(path, "{id}") && o.id == "" {
		return "", "", errors.New("supply -id before the action")
	}
	path = strings.ReplaceAll(path, "{node}", url.PathEscape(o.node))
	path = strings.ReplaceAll(path, "{id}", url.PathEscape(o.id))
	q := o.filters
	if q == nil {
		q = url.Values{}
	}
	add := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	pageSize := func() {
		if o.limit > 0 {
			q.Set("limit", fmt.Sprint(o.limit))
		}
	}
	page := func() {
		add("cursor", o.cursor)
		pageSize()
	}
	switch action {
	case "access-list", "human-accounts", "human-connections":
		page()
	case "address-review":
		if o.address == "" {
			return "", "", errors.New("supply -address before the action")
		}
		add("address", o.address)
		add("replacement", o.replacement)
		page()
	case "service":
		add("revision", o.serviceRevision)
	case "authority", "path-dependency":
		if o.node == "" || o.resource == "" {
			return "", "", errors.New("supply -node and -resource before the action")
		}
		add("node", o.node)
		add("resource", o.resource)
	case "probes", "probe", "probe-health", "capabilities":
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
			page()
		}
	case "route-plan":
		add("run_id", o.runID)
	case "incidents", "incident-transitions":
		add("policy", o.policyID)
		add("revision", o.policyRevision)
		if action == "incidents" {
			add("node", o.node)
			add("resource", o.resource)
			page()
		} else {
			if o.policyID == "" || o.policyRevision == "" || o.incidentDomain == "" {
				return "", "", errors.New("supply -policy, -revision and -domain before the action")
			}
			add("domain", o.incidentDomain)
			add("after_sequence", o.afterSequence)
			pageSize()
		}
	case "alert-deliveries":
		add("channel", o.channel)
		add("incident", o.incidentID)
		add("policy", o.policyID)
		add("revision", o.policyRevision)
		add("state", o.state)
		page()
	case "alert-delivery":
		add("after_attempt", o.afterAttempt)
		pageSize()
	case "streams", "history", "capacity":
		page()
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
	case "local-resource":
		if o.resource == "" {
			return "", "", errors.New("supply -resource before local-resource")
		}
		add("key", o.resource)
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return cmd.kind.method, path, nil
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
	f.String("engine", "", "native engine")
	f.StringVar(&o.state, "state", "", "job state (attention for uncertain/rejected) or connection filter (active/retired/all)")
	f.String("q", "", "identity search")
	f.String("group", "", "node group ID")
	for name, help := range map[string]string{
		"role": "node role", "contact": "authenticated contact state",
		"dependency": "exact path dependency JSON", "source": "sender node ID", "destination": "receiver node ID", "direction": "a_to_b or b_to_a", "workload": "tcp or udp",
	} {
		f.String(name, "", help)
	}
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
	f.Usage = func() {} // Keep parser diagnostics separate from explicit help.
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			f.SetOutput(stderr)
			printOpsUsage(stderr)
			f.PrintDefaults()
			return nil
		}
		detail := "invalid CLI arguments; see nodrix ops -help"
		// Never expose the argument or a raw parser error in logs.
		switch {
		case strings.Contains(err.Error(), "for flag -limit:"):
			detail = "use an integer for -limit"
		case strings.Contains(err.Error(), "for flag -timeout:"):
			detail = "use a duration for -timeout such as 5s"
		}
		return diagnostic.WithDetail("ops.arguments", "validation", detail, err)
	}
	var problem string
	switch {
	case f.NArg() != 1:
		problem = "select one action after all flags; see nodrix ops -help"
	case !filepath.IsAbs(o.socket):
		problem = "supply -socket with an absolute path"
	case o.limit < 0:
		problem = "use a nonnegative -limit (0 uses the server default)"
	case o.timeout < 0:
		problem = "use a nonnegative -timeout such as 5s"
	}
	if problem != "" {
		return diagnostic.Known("ops.arguments", "validation", errors.New(problem))
	}
	action := f.Arg(0)
	filters, err := opsListFilters(action, f)
	if err != nil {
		return diagnostic.Known("ops.arguments", "validation", err)
	}
	o.filters = filters
	method, path, err := o.request(action)
	if err != nil {
		return diagnostic.Known("ops.arguments", "validation", err)
	}
	var body io.Reader
	if opsCommands[action].kind.jsonInput {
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
	mutating := opsCommands[action].kind.mutating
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
