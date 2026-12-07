package main

import (
	"errors"
	"fmt"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/protocol"
)

var frpFormFields = []string{"frp_control", "frp_proxy_bind", "frp_force_tls", "frp_registration_bind", "frp_registration_credential",
	"frp_server", "frp_source", "frp_enable_tls", "frp_server_name", "frp_system_ca", "frp_login_fail_exit", "frp_client_id", "frp_user",
	"frp_certificate", "frp_key", "frp_trusted_ca", "frp_proxies_empty"}

var frpProxyFields = []string{"frp_proxy_name", "frp_proxy_protocol", "frp_proxy_backend", "frp_proxy_port"}
var frpPortFields = []string{"frp_port_start", "frp_port_end"}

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
			o.FRPProxyRows = append(o.FRPProxyRows, map[string]string{"frp_proxy_name": p.Name, "frp_proxy_protocol": p.Protocol, "frp_proxy_backend": p.Backend, "frp_proxy_port": fmt.Sprint(p.RemotePort)})
		}
		tls = c.TLS
	}
	f["frp_certificate"], f["frp_key"], f["frp_trusted_ca"] = tls.Certificate, tls.Key, tls.TrustedCA
}

// Keep all attempted values on validation failure. Repeated fields are
// positional rows, not independent arrays that can silently lose a column.
func frpFormRows(values url.Values, fields []string) ([]map[string]string, bool) {
	count := 0
	for _, k := range fields {
		count = max(count, len(values[k]))
	}
	rows := make([]map[string]string, count)
	complete := true
	for i := range rows {
		rows[i] = map[string]string{}
		for _, k := range fields {
			if len(values[k]) != count {
				complete = false
			}
			if i < len(values[k]) {
				rows[i][k] = values[k][i]
			}
		}
	}
	return rows, complete
}

func frpFormError(stage, detail string) error {
	return diagnostic.Known("operations.spec."+stage, "validation", errors.New(detail))
}

func parseFRPOperationForm(o *panelOperations, values url.Values) (protocol.FRP, error) {
	f := o.Form
	for _, k := range frpFormFields {
		f[k] = values.Get(k)
	}
	proxies, proxiesOK := frpFormRows(values, frpProxyFields)
	ports, portsOK := frpFormRows(values, frpPortFields)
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
			if r["frp_proxy_name"] == "" && r["frp_proxy_backend"] == "" && r["frp_proxy_port"] == "" && (r["frp_proxy_protocol"] == "" || r["frp_proxy_protocol"] == "tcp") {
				continue
			}
			port, e := parsePort(r["frp_proxy_port"])
			if e != nil {
				return v, frpFormError("frp.proxy_port", "Invalid FRP remote port.")
			}
			c.Proxies = append(c.Proxies, protocol.FRPProxy{Name: r["frp_proxy_name"], Protocol: r["frp_proxy_protocol"], Backend: r["frp_proxy_backend"], RemotePort: port})
		}
		v.Client = c
	default:
		return v, frpFormError("frp.role", "Select an FRP server or client.")
	}
	// The existing preview validates the exact native resource and selects
	// the negotiated command codec. No extra UI-only policy.
	return v, nil
}
