package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func (c *operatorConsole) choice(en, fa string, options []string, fallback string) (string, error) {
	return c.choiceLabels(en, fa, options, fallback, nil)
}

func (c *operatorConsole) choiceLabels(en, fa string, options []string, fallback string, label func(string) string) (string, error) {
	displayed := options
	if label != nil {
		displayed = make([]string, len(options))
		for i, option := range options {
			displayed[i] = option
			if description := label(option); description != option {
				displayed[i] += " = " + description
			}
		}
	}
	for {
		v, err := c.required(en+" ("+strings.Join(displayed, " / ")+")", fa+" ("+strings.Join(displayed, " / ")+")", fallback)
		if err != nil {
			return "", err
		}
		if slices.Contains(options, v) {
			return v, nil
		}
		c.line("Choose a displayed value.", "یکی از مقادیر نمایش داده‌شده را انتخاب کنید.")
	}
}

func (c *operatorConsole) formFields(values url.Values, fields ...consoleField) error {
	for _, f := range fields {
		v, err := c.field(f, values.Get(f.key), "resource")
		if err != nil {
			return err
		}
		values.Set(f.key, v)
	}
	return nil
}

func (c *operatorConsole) guidedResource() error {
	v := url.Values{}
	eng, err := c.choice("Native resource kind", "نوع منبع بومی", nativeOperationEngines(), "")
	if err != nil {
		return err
	}
	v.Set("engine", eng)
	options := nativeOperationActions()
	if c.role == "agent" {
		options = append(options, "takeover", "release")
	}
	action, err := c.choice("Resource action", "عملیات منبع", options, "ensure")
	if err != nil {
		return err
	}
	v.Set("action", action)
	// A local socket is still the authority for local requests. The
	// Controller requires the exact intended enrolled node.
	if c.role == "controller" {
		if err = c.formFields(v, fieldNode); err != nil {
			return err
		}
	}
	id := diagnostic.NewRequestID()
	instance := id
	if eng == "stl" {
		instance = "lnk_" + id
	}
	if action != "ensure" {
		instance = ""
	}
	instance, err = c.required("Exact resource instance ID", "شناسه دقیق منبع", instance)
	if err != nil {
		return err
	}
	v.Set("instance", instance)
	v.Set("draft_id", id)
	// All input mapping is shared with the Web form. The local API and
	// native engine remain responsible for validation and authorization.
	switch eng {
	case "stl":
		backend, err := c.choiceLabels("STL backend", "Backend تانل STL", protocol.STLPlainModes(), "gre", func(v string) string { return nativeEngineModeLabel("stl", v) })
		if err != nil {
			return err
		}
		v.Set("backend", backend)
		if err = c.formFields(v,
			consoleField{"underlay_local", "Local underlay IPv4", "IPv4 بستر محلی", true},
			consoleField{"underlay_peer", "Peer underlay IPv4", "IPv4 بستر مقابل", true},
			consoleField{"local", "Local tunnel CIDR", "CIDR تانل محلی", true},
			consoleField{"peer", "Peer tunnel CIDR", "CIDR تانل مقابل", true}); err != nil {
			return err
		}
		if stlModeGRE(backend) {
			if err = c.formFields(v, consoleField{"key", "Optional GRE key", "کلید اختیاری GRE", false}); err != nil {
				return err
			}
		}
		if stlModeUDPPorts(backend) {
			if err = c.formFields(v, consoleField{"udp_port", "UDP receive port", "پورت دریافت UDP", stlModeGRE(backend)}); err != nil {
				return err
			}
		}
		advanced, e := c.choice("Advanced native STL settings?", "تنظیمات بومی پیشرفته STL؟", []string{"yes", "no"}, "no")
		if e != nil {
			return e
		}
		if advanced == "yes" {
			if err = c.guidedPlainSTLAdvanced(v, "", stlModeGRE(backend)); err != nil {
				return err
			}
		}
	case "backhaul":
		role, err := c.choice("Backhaul role", "نقش Backhaul", []string{protocol.BackhaulServer, protocol.BackhaulClient}, "")
		if err != nil {
			return err
		}
		v.Set("role", role)
		mode, err := c.choiceLabels("Backhaul transport", "انتقال Backhaul", protocol.NativeBackhaulTransports(), protocol.BackhaulTCP, func(v string) string { return nativeEngineModeLabel("backhaul", v) })
		if err != nil {
			return err
		}
		v.Set("transport", mode)
		if err = c.formFields(v, consoleField{"tunnel", "Tunnel endpoint host:port", "آدرس و پورت تانل", true}, consoleField{"credential", "Local credential reference (not secret)", "مرجع محلی Credential (نه مقدار محرمانه)", true}); err != nil {
			return err
		}
		if role == protocol.BackhaulServer {
			if err = c.connectionRows(v, backhaulMappingFields); err != nil {
				return err
			}
			profile, _ := protocol.BackhaulProfile(mode)
			if profile.AcceptUDP {
				udp, e := c.choice(panelText("en", "connection_enable_udp_forwarding"), panelText("fa", "connection_enable_udp_forwarding"), []string{"yes", "no"}, "no")
				if e != nil {
					return e
				}
				v.Set("accept_udp", udp)
			}
			if profile.TLS {
				if err = c.formFields(v, consoleField{"certificate", "Local certificate reference", "مرجع محلی گواهی", true}, consoleField{"private_key", "Local key reference", "مرجع محلی کلید", true}); err != nil {
					return err
				}
			}
		}
		advanced, e := c.choice("Advanced native Backhaul settings?", "تنظیمات بومی پیشرفته Backhaul؟", []string{"yes", "no"}, "no")
		if e != nil {
			return e
		}
		if advanced == "yes" {
			if err = c.guidedBackhaulOptions(v, mode, role); err != nil {
				return err
			}
		}
	case "frp":
		if err = c.frpForm(v); err != nil {
			return err
		}
	case "address":
		if err = c.formFields(v, consoleField{"ip", "Logical IPv4", "IPv4 منطقی", true}); err != nil {
			return err
		}
	case "route":
		attachment, e := c.choice("Attachment identity", "هویت اتصال", []string{"stl-link", "typed"}, "stl-link")
		if e != nil {
			return e
		}
		v.Set("attachment_kind", attachment)
		if attachment == "typed" {
			if err = c.formFields(v, consoleField{"attachment_engine", "Attachment engine", "انجین اتصال", true}, consoleField{"attachment_instance", "Attachment instance ID", "شناسه اتصال", true}); err != nil {
				return err
			}
		} else if err = c.formFields(v, consoleField{"link_id", "Exact STL link ID", "شناسه دقیق لینک STL", true}); err != nil {
			return err
		}
		if err = c.formFields(v, consoleField{"source", "Source IPv4", "IPv4 مبدا", true}, consoleField{"destination", "Destination IPv4", "IPv4 مقصد", true}, consoleField{"metric", "Route metric", "Metric مسیر", true}); err != nil {
			return err
		}
	}
	// The existing form parser and protocol validate the same resource
	// payload. Advanced exact repair/transition and protected WireGuard
	// use their existing typed workflows.
	command, err := parseNativeOperationForm(&panelOperations{Form: map[string]string{}}, v)
	if err != nil {
		return err
	}
	if err = command.Resource.Validate(); err != nil {
		return diagnostic.Known("console.resource", "validation", err)
	}
	raw, err := json.Marshal(command)
	if err != nil {
		return err
	}
	if c.role == "controller" {
		if err = c.show(command); err != nil {
			return err
		}
	}
	args := []string{"-socket", c.socket}
	if c.role == "agent" {
		// Local authorization is still the kernel peer and Agent grants.
		// The existing selected route additionally binds the intended
		// node/epoch without requiring a separate capability-read grant.
		command.Node, err = c.identifier("Expected local Agent node ID", "شناسه مورد انتظار Agent محلی", "")
		if err != nil {
			return err
		}
		command.Epoch, err = c.identifier("Expected local Agent epoch", "Epoch مورد انتظار Agent محلی", "")
		if err != nil {
			return err
		}
		if err = c.show(command); err != nil {
			return err
		}
		raw, err = json.Marshal(command)
		if err != nil {
			return err
		}
		if err = c.confirm("Request the exact local operation on this node and epoch?", "عملیات دقیق محلی روی این نود و Epoch درخواست شود؟"); err != nil {
			return err
		}
		var result bytes.Buffer
		err = runOpsRequest(c.ctx, c.socket, "local-operation", http.MethodPost, "/v1/operations/selected", bytes.NewReader(raw), &result)
		c.noteLocalResponse(err)
		c.result(result.Bytes(), err)
		return nil
	}
	return c.dispatch(consoleAction{action: "preview", prepare: true}, args, raw)
}

func (c *operatorConsole) guidedFRPOptions(v url.Values, scope string, pair bool) error {
	group := "frp_" + scope + "_options"
	advanced, err := c.choice(panelText("en", group)+"?", panelText("fa", group)+"؟", []string{"yes", "no"}, "no")
	if err != nil || advanced == "no" {
		return err
	}
	c.line(panelText("en", "frp_options_hint"), panelText("fa", "frp_options_hint"))
	if pair && scope == "server" && (v.Get("frp_client_protocol") == "quic" || v.Get("frp_client_protocol") == "kcp") {
		c.line(panelText("en", "frp_udp_pair_hint"), panelText("fa", "frp_udp_pair_hint"))
	}
	for _, option := range frpOptionFields(scope) {
		current := v.Get(option.Key)
		if key, values, ok := strings.Cut(option.When(pair), ":"); ok && current == "" {
			selected := v.Get(key)
			if !(values == "*" && selected != "") && !slices.Contains(strings.Split(values, ","), selected) {
				continue
			}
		}
		en, fa := panelText("en", option.Key), panelText("fa", option.Key)
		var answer string
		if choices := option.Choices(); len(choices) > 0 {
			if current == "" {
				current = "default"
			}
			answer, err = c.choice(en, fa, append([]string{"default", "/clear"}, choices...), current)
			if answer == "default" {
				answer = ""
			}
		} else {
			answer, err = c.ask(en, fa, current)
		}
		if err != nil {
			return err
		}
		if answer == "/clear" {
			answer = ""
		}
		v.Set(option.Key, answer)
		if option.Key == "frp_server_vhost_https_port" && answer != "" {
			c.line(panelText("en", "frp_https_share_hint"), panelText("fa", "frp_https_share_hint"))
		}
		if option.Key == "frp_client_protocol" && answer == "wss" {
			c.line(panelText("en", "frp_wss_hint"), panelText("fa", "frp_wss_hint"))
		}
		if option.Key == "frp_client_protocol" && answer == "quic" {
			c.line(panelText("en", "frp_quic_source_hint"), panelText("fa", "frp_quic_source_hint"))
		}
	}
	return nil
}

// Creation and edit use the same prompts. A protocol change replaces
// only the incompatible addressing fields, keeping all common options.
func (c *operatorConsole) guidedFRPProxy(row url.Values, pair bool) error {
	prefix := "frp_proxy_"
	if pair {
		prefix = "proxy_"
	}
	if err := c.formFields(row, consoleField{prefix + "name", panelText("en", "frp_proxy_name"), panelText("fa", "frp_proxy_name"), true}); err != nil {
		return err
	}
	kind, err := c.choiceLabels(panelText("en", "service_protocol"), panelText("fa", "service_protocol"), protocol.NativeFRPProxyTypes(), row.Get(prefix+"protocol"), frpProxyTypeLabel)
	if err != nil {
		return err
	}
	row.Set(prefix+"protocol", kind)
	if err = c.formFields(row, consoleField{prefix + "backend", "Backend host:port", "آدرس و پورت مقصد", true}); err != nil {
		return err
	}
	keys := frpRouteKeys(kind)
	if len(keys) == 0 {
		if err = c.formFields(row, consoleField{prefix + "port", panelText("en", "proxy_port"), panelText("fa", "proxy_port"), !pair}); err != nil {
			return err
		}
	} else {
		row.Set(prefix+"port", "")
		c.line(panelText("en", "frp_route_hint"), panelText("fa", "frp_route_hint"))
		if kind == "https" {
			c.line(panelText("en", "frp_https_hint"), panelText("fa", "frp_https_hint"))
		}
	}
	for _, key := range frpRouteFields {
		if !slices.Contains(keys, key) {
			row.Set(key, "")
			continue
		}
		answer, err := c.ask(panelText("en", key), panelText("fa", key), row.Get(key))
		if err != nil {
			return err
		}
		if answer == "/clear" {
			answer = ""
		}
		row.Set(key, answer)
	}
	return c.guidedFRPOptions(row, "proxy", pair)
}

func (c *operatorConsole) frpForm(v url.Values) error {
	role, err := c.choice("FRP endpoint role", "نقش Endpoint در FRP", []string{"server", "client"}, "")
	if err != nil {
		return err
	}
	v.Set("role", role)
	if err = c.formFields(v, consoleField{"credential", "Local credential reference (not secret)", "مرجع محلی Credential (نه مقدار محرمانه)", true}); err != nil {
		return err
	}
	if role == "server" {
		if err = c.formFields(v, consoleField{"frp_control", "Control bind host:port", "آدرس و پورت کنترل", true}, consoleField{"frp_proxy_bind", "Proxy bind address (optional)", "آدرس Bind پروکسی (اختیاری)", false}, consoleField{"frp_registration_bind", "Registration bind (optional)", "آدرس ثبت FRP (اختیاری)", false}, consoleField{"frp_registration_credential", "Registration credential reference (optional)", "مرجع Credential ثبت (اختیاری)", false}); err != nil {
			return err
		}
		tls, e := c.choice("Force TLS", "الزام TLS", []string{"yes", "no"}, "no")
		if e != nil {
			return e
		}
		v.Set("frp_force_tls", tls)
		for {
			more, e := c.choice("Add explicit proxy port range", "افزودن بازه پورت پروکسی", []string{"yes", "no"}, "no")
			if e != nil {
				return e
			}
			if more == "no" {
				break
			}
			row := url.Values{}
			if e = c.formFields(row, consoleField{"frp_port_start", "First port", "پورت ابتدا", true}, consoleField{"frp_port_end", "Last port", "پورت انتها", true}); e != nil {
				return e
			}
			for _, k := range frpPortFields {
				v.Add(k, row.Get(k))
			}
		}
	} else {
		if err = c.formFields(v, consoleField{"frp_server", "FRP server host:port", "آدرس و پورت FRP Server", true}, consoleField{"frp_source", "Source bind (optional)", "آدرس مبدا (اختیاری)", false}, consoleField{"frp_client_id", "Client ID (optional)", "شناسه Client (اختیاری)", false}, consoleField{"frp_user", "User prefix (optional)", "پیشوند کاربر (اختیاری)", false}, consoleField{"frp_server_name", "TLS server name (optional)", "نام TLS سرور (اختیاری)", false}); err != nil {
			return err
		}
		for _, f := range []consoleField{{"frp_enable_tls", "Enable TLS", "فعال‌سازی TLS", false}, {"frp_system_ca", "Use system trust", "استفاده از CA سیستم", false}} {
			answer, e := c.choice(f.en, f.fa, []string{"yes", "no"}, "no")
			if e != nil {
				return e
			}
			v.Set(f.key, answer)
		}
		for {
			more, e := c.choice("Add proxy", "افزودن پروکسی", []string{"yes", "no"}, "no")
			if e != nil {
				return e
			}
			if more == "no" {
				break
			}
			row := url.Values{}
			if e = c.guidedFRPProxy(row, false); e != nil {
				return e
			}
			for _, k := range frpProxyFields {
				v.Add(k, row.Get(k))
			}
		}
		if len(v["frp_proxy_name"]) == 0 {
			v.Set("frp_proxies_empty", "yes")
		}
	}
	if err = c.guidedFRPOptions(v, role, false); err != nil {
		return err
	}
	return c.formFields(v, consoleField{"frp_certificate", "Local certificate reference (optional)", "مرجع گواهی محلی (اختیاری)", false}, consoleField{"frp_key", "Local key reference (optional)", "مرجع کلید محلی (اختیاری)", false}, consoleField{"frp_trusted_ca", "Local CA reference (optional)", "مرجع CA محلی (اختیاری)", false})
}

// Source inspection needs only an archive. With a destination, ask for
// the plan output before inspecting the database, in both entry points.
func (c *operatorConsole) recoveryFields(x recoveryMenuAction) ([]string, error) {
	args := slices.Clone(x.args)
	destination := false
	for _, f := range x.fields {
		if x.args[0] == "plan" && !destination && (f == "plan" || f == "agent-config") {
			continue
		}
		var err error
		var val string
		switch {
		case f == "manifest-sha256":
			val, err = c.digest(f, "ورودی "+f)
		case f == "history-scope":
			val, err = c.checked("history-scope (full_database / without_telemetry_history, optional)", "دامنه سوابق (full_database / without_telemetry_history، اختیاری)", "", false, func(s string) bool { return recovery.BackupHistoryScope(s).Valid() }, "Choose full_database or without_telemetry_history. Empty includes all history.", "full_database یا without_telemetry_history را انتخاب کنید. مقدار خالی همه سوابق را شامل می‌شود.")
		case x.optionalField(f):
			val, err = c.ask(f+" (optional)", "ورودی "+f+" (اختیاری)", "")
		default:
			val, err = c.required(f, "ورودی "+f, "")
		}
		if err != nil {
			return nil, err
		}
		if val != "" {
			if f == "config" {
				destination = true
			}
			args = append(args, "-"+f, val)
		}
	}
	return args, nil
}

// Localized presentation of existing recovery CLI. The separate structured
// recovery command retains its original contract.
func (c *operatorConsole) recoveryMenu() error {
	items := recoveryMenuActions()
	page := 0
	for {
		var rows []string
		for i, e := range items {
			rows = append(rows, fmt.Sprintf("%d. %s", i+1, c.tr(e.en, e.fa)))
		}
		n, err := c.menuChoice(&page, "Backup and recovery", "پشتیبان‌گیری و بازیابی", rows, c.tr("0. Back", "0. بازگشت"), c.tr("Select (/back)", "انتخاب (/back)"))
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		x := items[n-1]
		args, err := c.recoveryFields(x)
		if err == nil && x.confirm {
			err = c.confirm("Confirm exact selection, prerequisites, isolation and recovery choices?", "انتخاب دقیق، پیش‌نیازها، جداسازی و شرایط بازیابی تأیید می‌شود؟")
			if err == nil {
				args = append(args, "-confirm")
			}
			if err == nil && x.args[0] == "resume" {
				var ans bool
				ans, err = c.yesNo("If completion is uncertain, independently verified termination and restored data?", "اگر نتیجه نامشخص است، پایان عملیات و داده بازیابی‌شده مستقلاً بررسی شده است؟")
				if err == nil && ans {
					args = append(args, "-accept-reconciled")
				}
			}
		}
		if err == nil {
			err = runRecoveryCommand(c.ctx, args, c.in, c.out, c.out)
		}
		if errors.Is(err, io.EOF) || c.ctx.Err() != nil {
			return err
		}
		if errors.Is(err, errConsoleBack) {
			continue
		}
		if err != nil {
			c.result(nil, err)
		}
		if _, err = c.ask("Enter to return", "برای بازگشت Enter بزنید", ""); err != nil && !errors.Is(err, errConsoleBack) {
			return err
		}
	}
}

// The TUI offers a clear human choice, then uses the same optional
// RFC3339 value as the native/API registration document.
func (c *operatorConsole) registrationExpirySelection() (string, error) {
	for {
		v, err := c.required("Enrollment expiry: never or RFC3339 date", "انقضای عضویت: never یا تاریخ RFC3339", "never")
		if err != nil {
			return "", err
		}
		if v == "never" {
			return "", nil
		}
		if _, err := protocol.ParseRegistrationExpiry(v); err == nil {
			return v, nil
		}
		c.line("Enter never or a valid RFC3339 date.", "never یا تاریخ معتبر RFC3339 وارد کنید.")
	}
}

func (c *operatorConsole) guidedRegistration() error {
	v := url.Values{}
	if err := c.formFields(v, fieldNode); err != nil {
		return err
	}
	cert, err := c.digest("Client certificate DER SHA-256", "SHA-256 گواهی Client DER")
	if err != nil {
		return err
	}
	join, err := c.digest("Trimmed join credential SHA-256 (not secret)", "SHA-256 مقدار Join (نه خود مقدار محرمانه)")
	if err != nil {
		return err
	}
	expiry, err := c.registrationExpirySelection()
	if err != nil {
		return err
	}
	reg := protocol.NodeRegistration{Node: v.Get("node"), CertificateSHA256: cert, JoinSHA256: join, ExpiresAt: expiry}
	if err = c.show(reg); err != nil {
		return err
	}
	raw, err := json.Marshal(reg)
	if err != nil {
		return err
	}
	return c.dispatch(consoleAction{action: "register", confirm: true}, []string{"-socket", c.socket}, raw)
}
