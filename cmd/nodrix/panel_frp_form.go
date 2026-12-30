package main

import (
	"encoding/csv"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

var frpFormFields = slices.Concat(frpServerOptionKeys, frpClientOptionKeys, []string{"frp_control", "frp_proxy_bind", "frp_force_tls", "frp_registration_bind", "frp_registration_credential",
	"frp_server", "frp_source", "frp_enable_tls", "frp_server_name", "frp_system_ca", "frp_login_fail_exit", "frp_client_id", "frp_user",
	"frp_certificate", "frp_key", "frp_trusted_ca", "frp_proxies_empty"})

var frpProxyBase = []string{"frp_proxy_name", "frp_proxy_protocol", "frp_proxy_backend", "frp_proxy_port"}
var connectionProxyBase = []string{"proxy_name", "proxy_protocol", "proxy_backend", "proxy_port"}
var frpProxyFields = slices.Concat(frpProxyBase, frpProxyOptionKeys)
var frpPortFields = []string{"frp_port_start", "frp_port_end"}

var frpDomainFields = []string{"frp_proxy_custom_domains", "frp_proxy_subdomain"}
var frpRouteFields = slices.Concat(frpDomainFields, []string{"frp_proxy_locations", "frp_proxy_host_header_rewrite"})

func frpRouteKeys(kind string) []string {
	if kind == "http" {
		return frpRouteFields
	}
	if protocol.FRPRoutedProxy(kind) {
		return frpDomainFields
	}
	return nil
}

func frpRouteTypes(key string) string {
	var choices []string
	for _, kind := range protocol.NativeFRPProxyTypes() {
		if slices.Contains(frpRouteKeys(kind), key) {
			choices = append(choices, kind)
		}
	}
	return strings.Join(choices, ",")
}

// One CSV record per proxy keeps repeated form columns aligned, including
// literal commas in HTTP path prefixes. A blank field means no list.
func frpRouteList(items []string) string {
	if len(items) == 0 {
		return ""
	}
	// A literal empty prefix or console command must survive an edit.
	if len(items) == 1 && (items[0] == "" || items[0] == "/clear" || items[0] == "/back") {
		return strconv.Quote(items[0])
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(items)
	w.Flush()
	return strings.TrimSuffix(b.String(), "\n")
}

func parseFRPRouteList(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	r := csv.NewReader(strings.NewReader(raw))
	r.TrimLeadingSpace = true
	records, err := r.ReadAll()
	if err != nil || len(records) != 1 {
		return nil, frpFormError("frp.route", "Invalid FRP comma-separated list.")
	}
	return records[0], nil
}

func fillFRPRoute(row map[string]string, route *protocol.FRPRoute) {
	if route == nil {
		route = &protocol.FRPRoute{}
	}
	row["frp_proxy_custom_domains"] = frpRouteList(route.CustomDomains)
	row["frp_proxy_subdomain"] = route.Subdomain
	row["frp_proxy_locations"] = frpRouteList(route.Locations)
	row["frp_proxy_host_header_rewrite"] = route.HostHeaderRewrite
}

func parseFRPRoute(row map[string]string) (*protocol.FRPRoute, error) {
	if !slices.ContainsFunc(frpRouteFields, func(key string) bool { return row[key] != "" }) {
		return nil, nil
	}
	domains, err := parseFRPRouteList(row["frp_proxy_custom_domains"])
	if err != nil {
		return nil, err
	}
	locations, err := parseFRPRouteList(row["frp_proxy_locations"])
	if err != nil {
		return nil, err
	}
	return &protocol.FRPRoute{CustomDomains: domains, Subdomain: row["frp_proxy_subdomain"], Locations: locations, HostHeaderRewrite: row["frp_proxy_host_header_rewrite"]}, nil
}

func fillFRPOperationForm(o *panelOperations, v protocol.FRP) {
	f := o.Form
	for _, k := range frpFormFields {
		delete(f, k)
	}
	o.FRPProxyRows, o.FRPPortRows = nil, nil
	f["credential"] = v.Credential
	var tls protocol.FRPMaterial
	if s := v.Server; s != nil {
		f["role"], f["frp_control"], f["frp_proxy_bind"] = "server", s.Control, s.ProxyBind
		if s.ForceTLS {
			f["frp_force_tls"] = "yes"
		}
		if s.Registration != nil {
			f["frp_registration_bind"], f["frp_registration_credential"] = s.Registration.Bind, s.Registration.Credential
		}
		for _, r := range s.AllowPorts {
			o.FRPPortRows = append(o.FRPPortRows, map[string]string{"frp_port_start": fmt.Sprint(r.Start), "frp_port_end": fmt.Sprint(r.End)})
		}
		frpServerOptions(&s.Options).fill(f)
		tls = s.TLS
	} else if c := v.Client; c != nil {
		f["role"], f["frp_server"], f["frp_source"] = "client", c.Server, c.Source
		f["frp_client_id"], f["frp_user"], f["frp_server_name"] = c.ClientID, c.User, c.ServerName
		if c.EnableTLS {
			f["frp_enable_tls"] = "yes"
		}
		if c.UseSystemCA {
			f["frp_system_ca"] = "yes"
		}
		if c.LoginFailExit != nil {
			if *c.LoginFailExit {
				f["frp_login_fail_exit"] = "yes"
			} else {
				f["frp_login_fail_exit"] = "no"
			}
		}
		if c.Proxies != nil && len(c.Proxies) == 0 {
			f["frp_proxies_empty"] = "yes"
		}
		for _, p := range c.Proxies {
			row := map[string]string{"frp_proxy_name": p.Name, "frp_proxy_protocol": p.Protocol, "frp_proxy_backend": p.Backend, "frp_proxy_port": fmt.Sprint(p.RemotePort)}
			if protocol.FRPRoutedProxy(p.Protocol) {
				row["frp_proxy_port"] = ""
			}
			fillFRPRoute(row, p.Route)
			frpProxyOptions(&p.Options).fill(row)
			o.FRPProxyRows = append(o.FRPProxyRows, row)
		}
		frpClientOptions(&c.Options).fill(f)
		tls = c.TLS
	}
	f["frp_certificate"], f["frp_key"], f["frp_trusted_ca"] = tls.Certificate, tls.Key, tls.TrustedCA
}

func frpFormError(stage, detail string) error {
	return diagnostic.Known("operations.spec."+stage, "validation", errors.New(detail))
}

func parseFRPOperationForm(o *panelOperations, values url.Values) (protocol.FRP, error) {
	f := o.Form
	for _, k := range frpFormFields {
		f[k] = values.Get(k)
	}
	proxies, proxiesOK := nativeFormRows(values, frpProxyColumns(values, frpProxyBase))
	ports, portsOK := nativeFormRows(values, frpPortFields)
	o.FRPProxyRows, o.FRPPortRows = proxies, ports
	v := protocol.FRP{Credential: f["credential"]}
	tls := protocol.FRPMaterial{Certificate: f["frp_certificate"], Key: f["frp_key"], TrustedCA: f["frp_trusted_ca"]}
	parsePort := func(raw string) (uint16, error) {
		if raw == "" {
			return 0, nil
		}
		n, err := strconv.ParseUint(raw, 10, 16)
		return uint16(n), err
	}
	switch f["role"] {
	case "server":
		if !portsOK {
			return v, frpFormError("frp.ports", "Incomplete FRP port range row.")
		}
		s := &protocol.FRPServer{Control: f["frp_control"], ProxyBind: f["frp_proxy_bind"], ForceTLS: f["frp_force_tls"] == "yes", TLS: tls}
		if err := frpServerOptions(&s.Options).parse(f); err != nil {
			return v, err
		}
		if f["frp_registration_bind"] != "" || f["frp_registration_credential"] != "" {
			s.Registration = &protocol.FRPRegistrationConfig{Bind: f["frp_registration_bind"], Credential: f["frp_registration_credential"]}
		}
		for _, r := range ports {
			if r["frp_port_start"] == "" && r["frp_port_end"] == "" {
				continue
			}
			start, e := parsePort(r["frp_port_start"])
			end, e2 := parsePort(r["frp_port_end"])
			if e != nil || e2 != nil {
				return v, frpFormError("frp.ports", "Invalid FRP port range.")
			}
			s.AllowPorts = append(s.AllowPorts, protocol.FRPPortRange{Start: start, End: end})
		}
		v.Server = s
	case "client":
		if !proxiesOK {
			return v, frpFormError("frp.proxies", "Incomplete FRP proxy row.")
		}
		c := &protocol.FRPClient{Server: f["frp_server"], Source: f["frp_source"], EnableTLS: f["frp_enable_tls"] == "yes", TLS: tls, ServerName: f["frp_server_name"], UseSystemCA: f["frp_system_ca"] == "yes", ClientID: f["frp_client_id"], User: f["frp_user"]}
		if err := frpClientOptions(&c.Options).parse(f); err != nil {
			return v, err
		}
		switch f["frp_login_fail_exit"] {
		case "yes", "no":
			b := f["frp_login_fail_exit"] == "yes"
			c.LoginFailExit = &b
		case "":
		default:
			return v, frpFormError("frp.login", "Select the FRP login failure behavior.")
		}
		if f["frp_proxies_empty"] == "yes" {
			c.Proxies = []protocol.FRPProxy{}
		}
		for _, r := range proxies {
			var opts protocol.FRPProxyOptions
			if err := frpProxyOptions(&opts).parse(r); err != nil {
				return v, err
			}
			route, err := parseFRPRoute(r)
			if err != nil {
				return v, err
			}
			if route == nil && opts == (protocol.FRPProxyOptions{}) && r["frp_proxy_name"] == "" && r["frp_proxy_backend"] == "" && r["frp_proxy_port"] == "" && (r["frp_proxy_protocol"] == "" || r["frp_proxy_protocol"] == "tcp") {
				continue
			}
			port, e := parsePort(r["frp_proxy_port"])
			if e != nil {
				return v, frpFormError("frp.proxy_port", "Invalid FRP remote port.")
			}
			c.Proxies = append(c.Proxies, protocol.FRPProxy{Options: opts, Name: r["frp_proxy_name"], Protocol: r["frp_proxy_protocol"], Backend: r["frp_proxy_backend"], RemotePort: port, Route: route})
		}
		v.Client = c
	default:
		return v, frpFormError("frp.role", "Select an FRP server or client.")
	}
	// The existing preview validates the exact native resource and selects
	// the negotiated command codec. No extra UI-only policy.
	return v, nil
}
