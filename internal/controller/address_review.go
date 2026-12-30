package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// AddressReviewQuery selects literal addresses, not a new identity, a DNS
// resolution, or an instruction to change any of the matched records.
type AddressReviewQuery struct {
	Node, Address, Replacement, Cursor string
	Limit                              int64
}

type AddressReference struct {
	Field string `json:"field"`
	Role  string `json:"role"`
	Match string `json:"match"`
}

type AddressReferenceRecord struct {
	Kind             string             `json:"kind"`
	Node             string             `json:"node,omitempty"`
	Object           string             `json:"object"`
	Record           string             `json:"record,omitempty"`
	State            string             `json:"state"`
	WriterGeneration string             `json:"writer_generation,omitempty"`
	PriorWriter      bool               `json:"prior_writer,omitempty"`
	Fence            *int64             `json:"fence,omitempty"`
	LocalAuthority   *bool              `json:"local_authority,omitempty"`
	ObservedAt       *time.Time         `json:"observed_at,omitempty"`
	References       []AddressReference `json:"references"`
}

type AddressReviewPage struct {
	Node             string                   `json:"node"`
	Address          string                   `json:"address"`
	Replacement      string                   `json:"replacement,omitempty"`
	Epoch            string                   `json:"epoch"`
	WriterGeneration string                   `json:"writer_generation"`
	AsOf             time.Time                `json:"as_of"`
	Scope            string                   `json:"scope"`
	Items            []AddressReferenceRecord `json:"items"`
	NextCursor       string                   `json:"next_cursor,omitempty"`
}

// The comparison is advisory and intentionally does not resolve DNS,
// infer identity from an address, or consider a wildcard bind a match
// for every address. Normalize IP spelling and DNS case/final dot only.
func addressReviewHost(raw string) string {
	v := strings.TrimSpace(raw)
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		v = v[1 : len(v)-1]
		if _, err := netip.ParseAddr(v); err != nil {
			return ""
		}
	}
	if a, err := netip.ParseAddr(v); err == nil {
		return a.Unmap().String()
	}
	v = strings.ToLower(strings.TrimSuffix(v, "."))
	if v == "" || strings.Trim(v, ".") == "" || strings.IndexFunc(v, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
	}) >= 0 {
		return ""
	}
	return v
}

func addressReviewEndpoint(raw string) string {
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return ""
	}
	return addressReviewHost(host)
}

func addressReviewPrefix(raw string) string {
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return ""
	}
	return addressReviewHost(p.Addr().String())
}

func addressReviewURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return addressReviewHost(u.Hostname())
}

// Logical service locators are operator-defined. Only recognize an exact
// host, a host:port, or a URL host. Never return the original free-form
// locator (which could include credentials or other private components).
func addressReviewServiceLocator(raw string) string {
	for _, v := range []string{addressReviewHost(raw), addressReviewEndpoint(raw), addressReviewURL(raw)} {
		if v != "" {
			return v
		}
	}
	return ""
}

func ParseAddressReviewQuery(node, raw string) (AddressReviewQuery, error) {
	q := AddressReviewQuery{Node: node}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return q, ErrBrowseQuery
	}
	for k, v := range values {
		if len(v) != 1 || (k != "address" && k != "replacement" && k != "cursor" && k != "limit") {
			return q, ErrBrowseQuery
		}
	}
	q.Address, q.Replacement, q.Cursor = values.Get("address"), values.Get("replacement"), values.Get("cursor")
	q.Limit, err = historyLimit(values)
	if err != nil {
		return q, ErrBrowseQuery
	}
	return normalizeAddressReview(q)
}

func normalizeAddressReview(q AddressReviewQuery) (AddressReviewQuery, error) {
	q.Address = addressReviewHost(q.Address)
	replacement := strings.TrimSpace(q.Replacement)
	q.Replacement = addressReviewHost(replacement)
	if !protocol.ValidID(q.Node) || q.Address == "" || replacement != "" && q.Replacement == "" || q.Limit < 0 {
		return q, ErrBrowseQuery
	}
	if q.Limit == 0 {
		q.Limit = 100
	}
	return q, nil
}

type addressReferenceCollector struct {
	address, replacement string
	items                []AddressReference
}

func (c *addressReferenceCollector) add(field, role, host string) {
	if host == "" {
		return
	}
	match := ""
	if host == c.address {
		match = "current"
	} else if host == c.replacement {
		match = "replacement"
	}
	if match != "" {
		c.items = append(c.items, AddressReference{Field: field, Role: role, Match: match})
	}
}

// Enumerate only typed locator fields. Credentials, arbitrary labels,
// certificate references, free-form errors and historical JSON are not
// searched or disclosed. Keep local/peer/dial/identity roles distinct.
func (c *addressReferenceCollector) resource(prefix string, r protocol.Resource) {
	add := func(field, role, host string) { c.add(prefix+field, role, host) }
	if l := r.Link; l != nil {
		add("link.underlay_local", "local", addressReviewHost(l.UnderlayLocal))
		add("link.underlay_peer", "peer", addressReviewHost(l.UnderlayPeer))
		add("link.local", "allocation", addressReviewPrefix(l.Local))
		add("link.peer", "peer", addressReviewPrefix(l.Peer))
		if l.Carrier != nil {
			if w := l.Carrier.WSS; w != nil {
				add("link.carrier.wss.tls_server_name", "tls_identity", addressReviewHost(w.TLSServerName))
			}
			if q := l.Carrier.QUIC; q != nil {
				add("link.carrier.quic.tls_server_name", "tls_identity", addressReviewHost(q.TLSServerName))
			}
			if s := l.Carrier.Spoof; s != nil {
				add("link.carrier.spoof.bind_ipv4", "bind", addressReviewHost(s.BindIPv4))
				for _, list := range []struct{ field, role, raw string }{
					{"local_alternates", "local", s.LocalAlternates},
					{"peer_alternates", "peer", s.PeerAlternates},
					{"bind_alternates", "bind", s.BindAlternates},
				} {
					for i, ep := range strings.Split(list.raw, ",") {
						add(fmt.Sprintf("link.carrier.spoof.%s[%d]", list.field, i), list.role, addressReviewEndpoint(ep))
					}
				}
			}
			if m := l.Carrier.MASQUE; m != nil {
				add("link.carrier.masque.tls_server_name", "tls_identity", addressReviewHost(m.TLSServerName))
			}
		}
	}
	if a := r.Address; a != nil {
		add("address.ip", "allocation", addressReviewHost(a.IP))
	}
	if b := r.Route; b != nil {
		add("route.source", "local", addressReviewHost(b.Source))
		add("route.destination", "peer", addressReviewHost(b.Destination))
	}
	if b := r.Backhaul; b != nil {
		role := "dial"
		if b.Role == protocol.BackhaulServer {
			role = "bind"
		}
		add("backhaul.tunnel", role, addressReviewEndpoint(b.Tunnel))
		for i, m := range b.PortMappings() {
			field := fmt.Sprintf("backhaul.mappings[%d].", i)
			add(field+"bind", "bind", addressReviewEndpoint(m.Bind))
			// Backhaul's server mapping destination is interpreted by
			// its client. Do not infer a server-local dependency.
			add(field+"backend", "backend", addressReviewEndpoint(m.Backend))
		}
		if b.Native != nil && b.Native.Options.EdgeIP != nil {
			add("backhaul.native.options.edge_ip", "dial", addressReviewHost(*b.Native.Options.EdgeIP))
		}
	}
	if f := r.FRP; f != nil {
		if s := f.Server; s != nil {
			add("frp.server.control", "bind", addressReviewEndpoint(s.Control))
			add("frp.server.proxy_bind", "bind", addressReviewHost(s.EffectiveProxyBind()))
			if s.Registration != nil {
				add("frp.server.registration.bind", "bind", addressReviewEndpoint(s.Registration.Bind))
			}
		}
		if v := f.Client; v != nil {
			add("frp.client.server", "dial", addressReviewEndpoint(v.Server))
			add("frp.client.source", "local", addressReviewHost(v.Source))
			add("frp.client.server_name", "tls_identity", addressReviewHost(v.ServerName))
			for i, p := range v.Proxies {
				add(fmt.Sprintf("frp.client.proxies[%d].backend", i), "backend", addressReviewEndpoint(p.Backend))
			}
		}
	}
	if p := r.Probe; p != nil {
		add("probe.spec.address", "measurement", addressReviewHost(p.Spec.Address))
		add("probe.spec.bind_address", "local", addressReviewHost(p.Spec.BindAddress))
		add("probe.spec.host", "application_identity", addressReviewHost(p.Spec.Host))
		add("probe.spec.dns_query", "dns_question", addressReviewHost(p.Spec.DNSQuery))
	}
}

func (c *addressReferenceCollector) command(v protocol.Command) error {
	if v.QuickPairing != nil {
		r, err := v.QuickPairing.Selection.Reservation(v.Node)
		if err != nil {
			return err
		}
		c.resource("selection.", r)
	} else {
		c.resource("resource.", v.Resource)
	}
	if t := v.ConfigurationTarget(); t != nil {
		c.resource("target.", *t)
	}
	if v.RouteTransition != nil {
		c.resource("guard.", v.RouteTransition.Guard)
	}
	if p := v.Path; p != nil {
		d := p.Direction
		c.add("path.sender.address", "measurement", addressReviewHost(d.Sender.Address))
		c.add("path.receiver.address", "measurement", addressReviewHost(d.Receiver.Address))
		if d.Service != nil {
			c.add("path.service.entry", "measurement", addressReviewEndpoint(d.Service.Entry))
		}
	}
	return nil
}

func (c *addressReferenceCollector) management(prefix string, p protocol.ManagementPathSelection) {
	c.add(prefix+"controller_url", "tls_authority", addressReviewURL(p.ControllerURL))
	c.add(prefix+"server_name", "tls_identity", addressReviewHost(p.ServerName))
	if p.Primary == "" {
		c.add(prefix+"primary", "dial", addressReviewURL(p.ControllerURL))
	} else {
		c.add(prefix+"primary", "dial", addressReviewEndpoint(p.Primary))
	}
	for i, v := range p.Alternates {
		c.add(fmt.Sprintf("%salternates[%d]", prefix, i), "dial", addressReviewEndpoint(v))
	}
}

type addressReviewPosition struct {
	Node, Address, Replacement, Epoch, Writer string
	Kind, RecordNode, Object, Record          string
}

func (s *Store) addressReviewPosition(q AddressReviewQuery) (addressReviewPosition, error) {
	p := addressReviewPosition{Node: q.Node, Address: q.Address, Replacement: q.Replacement, Epoch: s.epoch, Writer: s.writerGeneration}
	if q.Cursor == "" {
		return p, nil
	}
	var prev addressReviewPosition
	if cursorDecode(q.Cursor, &prev) != nil || prev.Node != p.Node || prev.Address != p.Address ||
		prev.Replacement != p.Replacement || prev.Epoch != p.Epoch || prev.Writer != p.Writer || prev.Kind == "" {
		return p, ErrBrowseQuery
	}
	return prev, nil
}

// Read the canonical effective record at its current fence, including
// absence precedence, and retain unresolved operations separately.
// During local authority, retain the last verified central/returned
// intent before takeover and qualified positive local receipts at the
// current fence as historical evidence, never as current native intent:
// receipt arrival order does not prove local execution order. Only current
// logical service declarations and saved SSH locator metadata are included.
// Never copy provider credentials or unrelated resolved jobs.
// A page is a consistent read-only snapshot; the continuation is scoped
// to this selection/writer, not a reservation or an all-fleet lock.
func (s *Store) ReviewAddressReferences(ctx context.Context, q AddressReviewQuery) (AddressReviewPage, error) {
	out := AddressReviewPage{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []AddressReferenceRecord{}, Scope: "retained_literal_references"}
	q, err := normalizeAddressReview(q)
	if err != nil {
		return out, err
	}
	out.Node, out.Address, out.Replacement = q.Node, q.Address, q.Replacement
	p, err := s.addressReviewPosition(q)
	if err != nil {
		return out, err
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1)", q.Node).Scan(&exists); err != nil {
		return out, err
	}
	if !exists {
		return out, diagnostic.Known("address_review.node", "validation", errors.New("select an existing node"))
	}
	rows, err := tx.Query(ctx, `WITH current_native(node,object,fence,spec,present,source,operation,local_authority) AS (
 SELECT a.node,a.resource,a.fence,`+currentResourceRecordFields+currentResourceRecordTables+`
), local_prior AS (
 SELECT a.node,a.resource AS object,p.fence,p.spec,p.operation
 FROM resource_authority a
 LEFT JOIN desired d ON d.node=a.node AND d.resource=a.resource
 LEFT JOIN returned_state r ON r.node=a.node AND r.resource=a.resource
 CROSS JOIN LATERAL (
  SELECT v.fence,v.spec,v.present,v.operation
  FROM (VALUES (d.verified_fence,d.spec,d.present,d.operation_id,1),
               (r.fence,r.spec,r.present,r.operation_id,0)) AS v(fence,spec,present,operation,priority)
  WHERE v.fence<a.fence ORDER BY v.fence DESC,v.priority DESC LIMIT 1
 ) p
 WHERE a.local_authority AND p.present
), records(kind,node,object,record,state,writer,fence,local_authority,data) AS (
 SELECT 'native',node,object,operation,source,'',fence,local_authority,spec FROM current_native WHERE present
 UNION ALL
 SELECT 'local_prior',node,object,operation,'prior_intent','',fence,true,spec FROM local_prior
 UNION ALL
 SELECT 'local_evidence',le.node,a.resource,le.id,'local_present','',a.fence,true,
 jsonb_build_object('command',le.command,'receipt',le.receipt)
 FROM resource_authority a JOIN local_evidence le
 ON le.node=a.node AND le.receipt->>'resource'=a.resource AND (le.receipt->>'current_fence')::bigint=a.fence
 WHERE a.local_authority AND le.receipt->>'state'='verified' AND le.receipt->>'local_authority'='true'
 AND (le.receipt->>'observed'='present' OR le.receipt->>'desired_lifecycle' IN ('active','stopped'))
 UNION ALL
 SELECT 'operation',j.node,j.resource,j.id,j.state,coalesce(j.command->>'writer_generation',''),(j.command->>'fence')::bigint,NULL::boolean,j.command
 FROM jobs j WHERE j.state IN ('queued','dispatched','uncertain')
 UNION ALL
 SELECT 'local_operation',le.node,coalesce(le.receipt->>'resource',''),le.id,'uncertain',coalesce(le.command->>'writer_generation',''),(le.command->>'fence')::bigint,NULL::boolean,le.command
 FROM local_evidence le WHERE le.receipt->>'state'='uncertain'
 UNION ALL
 SELECT 'management',n.id,'management','','reported',n.writer_generation,NULL::bigint,NULL::boolean,
 jsonb_build_object('enrolled',n.enrolled,'revoked',n.revoked,'writer_generation',n.writer_generation,
 'last_seen',CASE WHEN n.contact_generation=$1 AND n.writer_generation=$1 THEN n.last_seen END,'runtime',n.agent_runtime)
 FROM nodes n WHERE n.agent_runtime IS NOT NULL
 UNION ALL
 SELECT 'maintenance',u.node,'management',u.id,CASE WHEN u.dispatched_at IS NULL THEN 'queued' ELSE 'unresolved' END,u.writer_generation,NULL::bigint,NULL::boolean,u.request
 FROM agent_updates u WHERE u.finished_at IS NULL AND u.request ? 'management_change'
 UNION ALL
 SELECT 'service','',r.service,r.revision::text,'declared',r.writer_generation,NULL::bigint,NULL::boolean,r.document
 FROM services s JOIN service_revisions r ON r.service=s.id AND r.revision=s.revision
 WHERE NOT coalesce((r.document->>'retired')::boolean,false)
 UNION ALL
 SELECT 'ssh','',id,revision,'saved','',NULL::bigint,NULL::boolean,jsonb_build_object('address',address)
 FROM ssh_bootstrap_credentials
)
SELECT kind,node,object,record,state,writer,fence,local_authority,data FROM records
 WHERE (kind,node,object,record)>($2,$3,$4,$5)
 ORDER BY kind,node,object,record`, s.writerGeneration, p.Kind, p.RecordNode, p.Object, p.Record)
	if err != nil {
		return out, diagnostic.Wrap("address_review.query", err)
	}
	defer rows.Close()
	for rows.Next() {
		var item AddressReferenceRecord
		var raw []byte
		if err = rows.Scan(&item.Kind, &item.Node, &item.Object, &item.Record, &item.State, &item.WriterGeneration, &item.Fence, &item.LocalAuthority, &raw); err != nil {
			return out, diagnostic.Wrap("address_review.decode", err)
		}
		c := addressReferenceCollector{address: q.Address, replacement: q.Replacement}
		switch item.Kind {
		case "native", "local_prior":
			r := currentResourceRecord{spec: raw}
			v, e := r.resource(item.Object)
			if e != nil {
				return out, e
			}
			c.resource("", v)
		case "local_evidence":
			var v protocol.LocalEvidence
			if json.Unmarshal(raw, &v) != nil || v.Command.Validate() != nil ||
				v.Receipt.ValidateFor(v.Command, "local") != nil || v.Command.Node != item.Node ||
				v.Command.ID != item.Record || v.Receipt.Resource != item.Object ||
				item.Fence == nil || v.Receipt.CurrentFence != *item.Fence ||
				!v.Receipt.LocalAuthority || v.Receipt.State != "verified" {
				return out, diagnostic.Known("address_review.local_evidence", "integrity", errors.New("invalid retained local configuration evidence"))
			}
			// Takeover, inspection and other non-configuration records
			// do not establish a verified managed configuration. Legacy
			// positive-looking records without qualified presence do not
			// count either. Decode the receipt's actual committed target,
			// not the source settings of a successful configuration edit.
			if !v.Command.UpdatesDesiredResource() || !v.Receipt.ManagedConfigurationPresent(v.Command) {
				continue
			}
			resource, e := v.Receipt.VerifiedResource(v.Command)
			if e != nil || resource.Validate() != nil || resource.Key() != item.Object {
				return out, diagnostic.Known("address_review.local_evidence", "integrity", errors.New("invalid verified local configuration"))
			}
			c.resource("", resource)
		case "operation", "local_operation":
			var v protocol.Command
			if json.Unmarshal(raw, &v) != nil || v.Validate() != nil || v.Node != item.Node || v.ID != item.Record {
				return out, diagnostic.Known("address_review.operation", "integrity", errors.New("invalid retained operation"))
			}
			if err = c.command(v); err != nil {
				return out, err
			}
		case "management":
			var v struct {
				protocol.NodeInventory
				Runtime json.RawMessage `json:"runtime"`
			}
			if json.Unmarshal(raw, &v) != nil {
				return out, errors.New("invalid retained runtime record")
			}
			v.Node, v.ControllerWriterGeneration = item.Node, s.writerGeneration
			report := decodeAgentRuntime(v.NodeInventory, v.Runtime)
			if report != nil && report.ManagementPaths != nil {
				item.ObservedAt = &report.ReceivedAt
				c.management("", *report.ManagementPaths)
			}
		case "maintenance":
			var v protocol.AgentUpdateRequest
			if json.Unmarshal(raw, &v) != nil || v.Validate() != nil || v.ManagementChange == nil || v.Node != item.Node || v.ID != item.Record {
				return out, errors.New("invalid retained management change")
			}
			c.management("previous.", v.ManagementChange.Previous)
			c.management("desired.", v.ManagementChange.Desired)
		case "service":
			var v ServiceDocument
			if json.Unmarshal(raw, &v) != nil {
				return out, errors.New("invalid retained service declaration")
			}
			for _, e := range v.Endpoints {
				c.add("endpoint."+e.ID+".address", "logical_endpoint", addressReviewServiceLocator(e.Address))
			}
		case "ssh":
			var v struct {
				Address string `json:"address"`
			}
			if json.Unmarshal(raw, &v) != nil {
				return out, errors.New("invalid retained SSH locator")
			}
			c.add("address", "ssh_target", addressReviewEndpoint(v.Address))
		}
		if len(c.items) == 0 {
			continue
		}
		if int64(len(out.Items)) == q.Limit {
			out.NextCursor, err = cursorEncode(p)
			if err != nil {
				return out, err
			}
			break
		}
		item.References = c.items
		item.PriorWriter = (item.Kind == "operation" || item.Kind == "maintenance" || item.Kind == "service") && item.WriterGeneration != s.writerGeneration
		out.Items = append(out.Items, item)
		p.Kind, p.RecordNode, p.Object, p.Record = item.Kind, item.Node, item.Object, item.Record
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return out, diagnostic.Wrap("address_review.iterate", err)
	}
	return out, nil
}
