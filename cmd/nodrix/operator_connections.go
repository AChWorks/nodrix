package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The console shares the Web task's form compiler. Its own Unix peer
// identity is resolved by the existing Controller listener, not by the UI.
func (c *operatorConsole) connectionRequest(action string, args []string, input any, output any) error {
	var raw []byte
	var err error
	if input != nil {
		raw, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	return c.connectionRequestRaw(action, args, raw, output)
}

func (c *operatorConsole) connectionRequestRaw(action string, args []string, raw []byte, output any) error {
	var result, messages bytes.Buffer
	err := runOpsCommand(c.ctx, append(append([]string{"-socket", c.socket}, args...), action), bytes.NewReader(raw), &result, &messages)
	c.noteLocalResponse(err)
	if err != nil {
		return err
	}
	if output == nil {
		c.result(result.Bytes(), nil)
		return nil
	}
	return decodeConfig(bytes.NewReader(result.Bytes()), output)
}

func (c *operatorConsole) connectionFields(v url.Values, keys ...string) error {
	for _, key := range keys {
		label := connectionFieldLabelKey(v, key)
		value, err := c.ask(panelText("en", label), panelText("fa", label), v.Get(key))
		if err != nil {
			return err
		}
		v.Set(key, value)
	}
	return nil
}

// List page sizes are presentation only. A node or retained resource
// beyond the first page remains selectable, and no freshness gate is added.
func (c *operatorConsole) connectionNode(key string) (string, string, error) {
	var page controller.BrowsePage[protocol.NodeInventory]
	cursor := ""
	for {
		args := []string{"-limit", "25"}
		if cursor != "" {
			args = append(args, "-cursor", cursor)
		}
		if err := c.connectionRequest("nodes", args, nil, &page); err != nil {
			return "", "", err
		}
		for _, n := range page.Items {
			fmt.Fprintf(c.out, "  %s (%s", strconv.Quote(n.Node), panelText(c.lang, panelNodeState(n)))
			if contact := panelNodeContact(n, page.Epoch, page.AsOf); contact != "" {
				fmt.Fprintf(c.out, " · %s", panelText(c.lang, "node_contact_"+contact))
			}
			fmt.Fprint(c.out, ")")
			if name := panelNodeName(n); name != n.Node {
				fmt.Fprintf(c.out, " — %s", strconv.Quote(name))
			}
			if location := panelNodeLocation(n); location != "" {
				fmt.Fprintf(c.out, " · %s", strconv.Quote(location))
			}
			fmt.Fprintln(c.out)
		}
		label := panelText(c.lang, key)
		selected, err := c.required(label+" (node ID; /next for more)", label+" (شناسه نود؛ /next صفحه بعد)", "")
		if err != nil {
			return "", "", err
		}
		if selected == "/next" {
			if page.NextCursor == "" {
				c.line("No further page.", "صفحه دیگری وجود ندارد.")
				continue
			}
			cursor = page.NextCursor
			continue
		}
		if protocol.ValidID(selected) {
			return selected, page.WriterGeneration, nil
		}
		c.line("Enter a valid node ID.", "شناسه معتبر نود وارد کنید.")
	}
}

func (c *operatorConsole) connectionReuse(v url.Values) error {
	for _, node := range []string{v.Get("node_a"), v.Get("node_b")} {
		cursor := ""
		for {
			args := []string{"-node", node, "-limit", "25"}
			if cursor != "" {
				args = append(args, "-cursor", cursor)
			}
			var page controller.BrowsePage[controller.ResourceInventory]
			if err := c.connectionRequest("resources", args, nil, &page); err != nil {
				return err
			}
			choices := controller.ConnectionSelectableMembers(page)
			fmt.Fprintln(c.out, strconv.Quote(node))
			for i, sel := range choices {
				fmt.Fprintf(c.out, " %d. %s [%s]\n", i+1, strconv.Quote(sel.Resource), sel.Source)
			}
			next := false
			for {
				s, err := c.ask("Select member numbers (space-separated; /next, Enter done)", "شماره منابع (با فاصله؛ /next صفحه بعد، Enter پایان)", "")
				if err != nil {
					return err
				}
				if s == "" {
					break
				}
				if s == "/next" {
					if page.NextCursor == "" {
						c.line("No further page.", "صفحه دیگری وجود ندارد.")
						continue
					}
					cursor = page.NextCursor
					next = true
					break
				}
				var selected []string
				valid := true
				for _, part := range strings.Fields(s) {
					n, e := consoleNumber(part)
					if e != nil || n < 1 || n > len(choices) {
						valid = false
						break
					}
					selected = append(selected, selectionJSON(choices[n-1]))
				}
				if !valid {
					c.line("Select displayed numbers.", "شماره‌های نمایش داده شده را انتخاب کنید.")
					continue
				}
				for _, raw := range selected {
					found := false
					for _, prior := range v["reuse"] {
						if prior == raw {
							found = true
						}
					}
					if !found {
						v.Add("reuse", raw)
					}
				}
				c.line("Selected. Enter more numbers, /next, or Enter to finish.", "انتخاب شد. شماره‌های بیشتر، /next یا Enter برای پایان.")
			}
			if !next {
				break
			}
		}
	}
	return nil
}

func (c *operatorConsole) connectionCredential(v url.Values, side, engine string) error {
	key := "credential_" + side
	node := v.Get("node_" + side)
	cursor := ""
	for {
		var page controller.BrowsePage[controller.ConnectionCredentialReference]
		args := []string{"-node", node, "-engine", engine, "-limit", "25"}
		if cursor != "" {
			args = append(args, "-cursor", cursor)
		}
		if err := c.connectionRequest("connection-credential-references", args, nil, &page); err != nil {
			c.line(panelText("en", "connection_credential_unavailable"), panelText("fa", "connection_credential_unavailable"))
			return c.connectionFields(v, key)
		}
		for i, item := range page.Items {
			fmt.Fprintf(c.out, "  /%d. %s [%s]\n", i+1, strconv.Quote(item.Reference), strconv.Quote(item.Resource))
		}
		for {
			raw, err := c.ask(panelText("en", key)+" ("+node+"; /number, /next, or manual)", panelText("fa", key)+" ("+node+"؛ /شماره، /next یا ورود دستی)", v.Get(key))
			if err != nil {
				return err
			}
			if raw == "/next" {
				if page.NextCursor == "" {
					c.line("No further page.", "صفحه دیگری وجود ندارد.")
					continue
				}
				cursor = page.NextCursor
				break
			}
			if strings.HasPrefix(raw, "/") {
				n, err := consoleNumber(strings.TrimPrefix(raw, "/"))
				if err != nil || n < 1 || n > len(page.Items) {
					c.line("Select displayed numbers.", "شماره‌های نمایش داده شده را انتخاب کنید.")
					continue
				}
				raw = page.Items[n-1].Reference
			}
			v.Set(key, raw)
			return nil
		}
	}
}

func (c *operatorConsole) connectionRows(v url.Values, keys []string) error {
	for {
		add, err := c.choice("Add a mapping?", "نگاشت اضافه شود؟", []string{"yes", "no"}, "no")
		if err != nil {
			return err
		}
		if add == "no" {
			return nil
		}
		row := url.Values{}
		if err := c.connectionFields(row, keys...); err != nil {
			return err
		}
		columns := keys
		if slices.Equal(keys, connectionProxyBase) {
			if err := c.guidedFRPOptions(row, "proxy", true); err != nil {
				return err
			}
			columns = slices.Concat(keys, frpProxyOptionKeys)
		}
		if err := c.appendConnectionRow(v, row, columns); err != nil {
			return err
		}
	}
}

// Both the creation and instance editors keep the row private until
// the operator has corrected a partial mapping or cancelled the draft.
func (c *operatorConsole) appendConnectionRow(v, row url.Values, keys []string) error {
	if needsBackhaulEntry(row.Get("entry"), row.Get("end_port"), row.Get("backend")) {
		index := missingBackhaulEntry(len(v["entry"]) + 1)
		c.line(index.message("en"), index.message("fa"))
		label := connectionFieldLabelKey(row, "entry")
		entry, err := c.required(panelText("en", label), panelText("fa", label), "")
		if err != nil {
			return err
		}
		row.Set("entry", entry)
	}
	for _, key := range keys {
		v.Add(key, row.Get(key))
	}
	return nil
}

func (c *operatorConsole) guidedConnection() error {
	v := url.Values{"workflow_id": {"connection-" + diagnostic.NewRequestID()}}
	var writerGeneration string
	for _, key := range []string{"node_a", "node_b"} {
		n, writer, err := c.connectionNode(key)
		if err != nil {
			return err
		}
		v.Set(key, n)
		writerGeneration = writer
	}
	method, err := c.choice("Connectivity", "ارتباط", []string{"direct", "existing", "new"}, "direct")
	if err != nil {
		return err
	}
	v.Set("connectivity", method)
	if method == "existing" {
		if err = c.connectionReuse(v); err != nil {
			return err
		}
	} else if method == "new" {
		mode, e := c.choiceLabels("STL mode", "حالت STL", connectionSTLModes(), "gre", func(v string) string { return nativeEngineModeLabel("stl", v) })
		if e != nil {
			return e
		}
		v.Set("mode", mode)
		c.suggestConnection(v, true)
		if err = c.connectionFields(v, "underlay_a", "underlay_b", "prefix_a", "prefix_b"); err != nil {
			return err
		}
		if connectionQuickMode(mode) {
			if err = c.connectionQuickOptions(v, mode); err != nil {
				return err
			}
		} else {
			if stlModeGRE(mode) {
				if err = c.connectionFields(v, "gre_key"); err != nil {
					return err
				}
			}
			if stlModeUDPPorts(mode) {
				if err = c.connectionFields(v, "udp_port_a", "udp_port_b"); err != nil {
					return err
				}
			}
			mtu, e := c.choice("MTU policy", "سیاست MTU", []string{"native-default", "auto", "unmanaged", "manual"}, "native-default")
			if e != nil {
				return e
			}
			if mtu != "native-default" {
				v.Set("mtu_mode", mtu)
			}
			if mtu == "manual" {
				if err = c.connectionFields(v, "mtu_bytes"); err != nil {
					return err
				}
			}
			advanced, e := c.choice("Individual native settings?", "تنظیمات بومی اختصاصی هر سمت؟", []string{"yes", "no"}, "no")
			if e != nil {
				return e
			}
			if advanced == "yes" {
				for _, side := range []string{"a", "b"} {
					if e = c.guidedPlainSTLAdvanced(v, side, stlModeGRE(mode)); e != nil {
						return e
					}
				}
			}
		}
	}
	transfers := []string{"none", "frp"}
	for _, mode := range protocol.NativeBackhaulTransports() {
		transfers = append(transfers, "backhaul:"+mode)
	}
	transfer, err := c.choiceLabels("Optional transfer engine", "انجین انتقال اختیاری", transfers, "none", nativeTransferLabel)
	if err != nil {
		return err
	}
	v.Set("transfer", transfer)
	if transfer != "none" {
		side, e := c.choiceLabels("Server endpoint", "سمت Server", []string{"a", "b"}, "a", func(side string) string { return v.Get("node_" + side) })
		if e != nil {
			return e
		}
		v.Set("server_side", side)
		if transfer == "frp" {
			for _, role := range []string{"client", "server"} {
				if err = c.guidedFRPOptions(v, role, true); err != nil {
					return err
				}
			}
		}
		c.suggestConnection(v, false)
		if err = c.connectionFields(v, "server_host", "control_port"); err != nil {
			return err
		}
		engine := "frp"
		if isBackhaulTransfer(transfer) {
			engine = "backhaul"
		}
		c.line(panelText("en", "connection_auto_credentials"), panelText("fa", "connection_auto_credentials"))
		for _, side := range []string{"a", "b"} {
			if err = c.connectionCredential(v, side, engine); err != nil {
				return err
			}
		}
		advanced, e := c.choice("Override bind/dial?", "Bind/Dial تغییر کند؟", []string{"yes", "no"}, "no")
		if e != nil {
			return e
		}
		if advanced == "yes" {
			if err = c.connectionFields(v, "control_bind", "control_dial", "transfer_id"); err != nil {
				return err
			}
		}
		if isBackhaulTransfer(transfer) {
			if err = c.connectionRows(v, backhaulMappingFields); err != nil {
				return err
			}
			if connectionAcceptUDP(transfer) {
				udp, e := c.choice(panelText("en", "connection_enable_udp_forwarding"), panelText("fa", "connection_enable_udp_forwarding"), []string{"yes", "no"}, "no")
				if e != nil {
					return e
				}
				v.Set("accept_udp", udp)
			}
			if connectionTLS(transfer) {
				if err = c.connectionFields(v, "certificate", "private_key"); err != nil {
					return err
				}
			}
			native, e := c.choice("Advanced native Backhaul options?", "تنظیمات بومی پیشرفته Backhaul؟", []string{"yes", "no"}, "no")
			if e != nil {
				return e
			}
			if native == "yes" {
				mode, _ := strings.CutPrefix(transfer, "backhaul:")
				for _, role := range []string{protocol.BackhaulServer, protocol.BackhaulClient} {
					if err = c.guidedBackhaulOptions(v, mode, role); err != nil {
						return err
					}
				}
			}
		} else {
			if err = c.connectionRows(v, connectionProxyBase); err != nil {
				return err
			}
			tls, e := c.choice("Advanced FRP / TLS settings?", "تنظیمات پیشرفته FRP/TLS؟", []string{"yes", "no"}, "no")
			if e != nil {
				return e
			}
			if tls == "yes" {
				if err = c.connectionFields(v, "proxy_bind", "client_source", "server_name", "certificate", "private_key", "trusted_ca", "server_trusted_ca", "client_certificate", "client_private_key", "client_id", "client_user", "registration_bind", "registration_credential"); err != nil {
					return err
				}
				for _, key := range []string{"enable_tls", "force_tls", "system_ca"} {
					x, e := c.choice(panelText("en", key), panelText("fa", key), []string{"yes", "no"}, "no")
					if e != nil {
						return e
					}
					v.Set(key, x)
				}
				x, e := c.choice("Login failure", "خطای ورود", []string{"default", "yes", "no"}, "default")
				if e != nil {
					return e
				}
				if x != "default" {
					v.Set("login_fail_exit", x)
				}
				if e = c.connectionRows(v, frpPortFields); e != nil {
					return e
				}
			}
		}
	}
	name, err := c.ask("Connection name", "نام اتصال", v.Get("node_a")+" / "+v.Get("node_b"))
	if err != nil {
		return err
	}
	v.Set("name", name)
	d, err := c.connectionDraftForReview(v)
	if err != nil {
		return err
	}
	if connectionHasTransfer(v) {
		e := connectionTransferEndpoints(v)
		if e.ValidSide {
			fmt.Fprintf(c.out, "  %s: %s\n  %s: %s\n", panelText(c.lang, "connection_role_server"), strconv.Quote(e.ServerNode), panelText(c.lang, "connection_role_client"), strconv.Quote(e.ClientNode))
			fmt.Fprintf(c.out, "  %s: %s\n  %s: %s\n", panelText(c.lang, "connection_effective_bind"), strconv.Quote(e.Bind), panelText(c.lang, "connection_effective_dial"), strconv.Quote(e.Dial))
		}
	}
	if !connectionHasEffects(d) {
		// Reuse the selected node page's writer; catalog save still fences
		// against any writer change since that read.
		group := connectionGroupDraft(d, writerGeneration)
		return c.confirmConnectionGroup(group)
	}
	return c.reviewConnection("creation-pair-preview", d, d.WorkflowID)
}

// Correct a missing existing-path endpoint without discarding the other
// selections. The shared compiler still owns all endpoint validation.
func (c *operatorConsole) connectionDraftForReview(v url.Values) (controller.PairCreationDraft, error) {
	for {
		d, err := connectionFormDraft(v)
		if err == nil {
			return d, nil
		}
		desc := diagnostic.Describe(err)
		if !connectionExistingEndpointMissing(desc.Stage, desc.Class) {
			return d, err
		}
		c.line(panelText("en", "connection_endpoint_help_existing"), panelText("fa", "connection_endpoint_help_existing"))
		c.line("Enter only the missing fields; leave an ordinary field blank to supply explicit bind/dial endpoints.", "فقط فیلدهای ناقص را وارد کنید؛ برای تعیین مستقیم آدرس‌های Bind و Dial، فیلد معمولی را خالی بگذارید.")
		for _, key := range []string{"server_host", "control_port"} {
			if v.Get(key) != "" {
				continue
			}
			if e := c.connectionFields(v, key); e != nil {
				return d, e
			}
			if v.Get(key) == "" {
				// An explicit bind/dial pair is also supported. Leaving
				// either ordinary field empty selects that correction.
				break
			}
		}
		e := connectionTransferEndpoints(v)
		for _, field := range []struct{ key, value string }{
			{"control_bind", e.Bind}, {"control_dial", e.Dial},
		} {
			if field.value == "" {
				if e := c.connectionFields(v, field.key); e != nil {
					return d, e
				}
			}
		}
	}
}

// Use the same public native fields and single reviewed task as Web.
// Unspecified optional settings stay with the native provider.
func (c *operatorConsole) connectionQuickOptions(v url.Values, mode string) error {
	side, err := c.choice(panelText("en", "connection_creator_side"), panelText("fa", "connection_creator_side"), []string{"a", "b"}, "a")
	if err != nil {
		return err
	}
	v.Set("creator_side", side)
	if err = c.connectionFields(v, "link_id"); err != nil {
		return err
	}
	if mode == protocol.STLModeWireGuard {
		return c.connectionFields(v, "udp_port_a", "udp_port_b", "keepalive_a", "keepalive_b", "routed_prefixes_a", "routed_prefixes_b")
	}
	if connectionCarrierMode(mode) {
		for _, f := range connectionCarrierFields(mode) {
			if f.Key == "carrier_certificate_generation" && v.Get("carrier_server_trust") != "system" {
				continue
			}
			en, fa := panelText("en", f.Key), panelText("fa", f.Key)
			if len(f.Choices) > 0 {
				choices := append([]string(nil), f.Choices...)
				fallback := choices[0]
				if fallback == "" {
					choices[0] = "native-default"
					fallback = choices[0]
				}
				x, e := c.choice(en, fa, choices, fallback)
				if e != nil {
					return e
				}
				if x == "native-default" {
					x = ""
				}
				v.Set(f.Key, x)
			} else {
				x, e := c.ask(en, fa, v.Get(f.Key))
				if e != nil {
					return e
				}
				v.Set(f.Key, x)
			}
		}
		if mode != protocol.STLModeMASQUE {
			return nil
		}
	}
	mtu, err := c.choice("Creator MTU policy", "سیاست MTU سمت ایجادکننده", []string{"native-default", "auto", "unmanaged", "manual"}, "native-default")
	if err != nil {
		return err
	}
	if mtu != "native-default" {
		v.Set("mtu_mode", mtu)
	}
	if mtu == "manual" {
		return c.connectionFields(v, "mtu_bytes")
	}
	return nil
}

func (c *operatorConsole) reviewConnection(action string, draft any, id string) error {
	var review controller.CreationOwnerReview
	if err := c.connectionRequest(action, nil, draft, &review); err != nil {
		return err
	}
	if review.Plan.WorkflowID != id || review.Plan.Origin != "local-owner" || !protocol.ValidDigest(review.Digest) || len(review.Plan.Stages) == 0 {
		return errors.New("invalid exact Controller review")
	}
	for _, stage := range review.Plan.Stages {
		if len(stage.Commands) == 0 {
			return errors.New("empty reviewed stage")
		}
		for _, command := range stage.Commands {
			if err := command.ValidateReviewedPairing(); err != nil {
				return err
			}
		}
	}
	if review.BindObservationUnavailable {
		fmt.Fprintln(c.out, panelText(c.lang, "connection_bind_unavailable"))
	}
	for _, finding := range review.BindFindings {
		fmt.Fprintln(c.out, panelText(c.lang, "connection_bind_recorded"), finding.Node, finding.Stage, finding.Resource, finding.Claim)
	}
	fmt.Fprintln(c.out, panelText(c.lang, "connection_review_planned_notice"))
	for _, stage := range review.Plan.Stages {
		fmt.Fprintln(c.out, panelText(c.lang, "stage"), strconv.Quote(stage.ID))
		for _, command := range stage.Commands {
			member := connectionReviewMember(c.lang, command)
			fmt.Fprintf(c.out, "  %s · %s · %s\n", strconv.Quote(member.Node), strconv.Quote(member.Title), member.Action)
			if disposition := connectionReviewDisposition(c.lang, review.RetainedJobs[command.ID]); disposition != "" {
				fmt.Fprintln(c.out, "   ", disposition)
			}
			for _, field := range member.Fields {
				fmt.Fprintf(c.out, "    %s: %s\n", field.Label, strconv.Quote(field.Value))
			}
		}
	}
	if err := c.show(review); err != nil {
		return err
	}
	raw, err := json.Marshal(review)
	if err != nil {
		return err
	}
	if err = c.retainPrepared(raw, "connection-review.json"); err != nil {
		return err
	}
	if err = c.confirm("Confirm this exact reviewed connection?", "همین اتصال بررسی‌شده تأیید شود؟"); err != nil {
		return err
	}
	// If the transport reply is lost, the retained workflow identity and
	// optional exact document support readback/replay, not a fresh request.
	fmt.Fprintln(c.out, "workflow:", id)
	return c.connectionRequestRaw("creation-confirm", nil, raw, nil)
}

func (c *operatorConsole) confirmConnectionGroup(group controller.ConnectionChange) error {
	if err := c.show(group); err != nil {
		return err
	}
	en, fa := "Save this association only (no native effects)?", "فقط همین ارتباط منطقی ذخیره شود (بدون عملیات بومی)؟"
	if group.Kind == "workflow" {
		en, fa = "Save the new connection name (no native effects)?", "نام جدید اتصال ذخیره شود (بدون عملیات بومی)؟"
	}
	if err := c.confirm(en, fa); err != nil {
		return err
	}
	return c.connectionRequest("connection-save", nil, group, nil)
}

func connectionNativeMembers(detail controller.ConnectionDetail) []controller.CreationEvidenceMember {
	var out []controller.CreationEvidenceMember
	for _, member := range detail.Evidence.Members {
		if member.Current == nil {
			continue
		}
		engine, _, _ := strings.Cut(member.Current.Selection.Resource, ":")
		if engine == "stl" || engine == "backhaul" || engine == "frp" {
			out = append(out, member)
		}
	}
	return out
}

// Select the actual current record explicitly. A later replacement is
// shown separately from the historical association; no rebinding occurs.
func (c *operatorConsole) guidedConnectionMember(detail controller.ConnectionDetail) error {
	members := connectionNativeMembers(detail)
	options := []string{"cancel"}
	for i, m := range members {
		key := strconv.Itoa(i + 1)
		options = append(options, key)
		fmt.Fprintf(c.out, "  %s. %s / %s — %s (%s)\n", key, strconv.Quote(m.Current.Selection.Node), strconv.Quote(m.Current.Selection.Resource), panelText(c.lang, m.RecordState), panelText(c.lang, "connection_current_record"))
		if m.RecordState == "selection_changed" {
			c.line(panelText("en", "connection_current_changed_notice"), panelText("fa", "connection_current_changed_notice"))
		}
	}
	choice, err := c.choice("Select current native member", "عضو بومی جاری را انتخاب کنید", options, "cancel")
	if err != nil || choice == "cancel" {
		return err
	}
	index, _ := strconv.Atoi(choice)
	member := members[index-1]
	sel := member.Current.Selection
	if err = c.show(sel); err != nil {
		return err
	}
	actions := []string{"inspect", "diagnosis", "cancel"}
	if member.Inspection != nil {
		c.line(panelText("en", "connection_inspection_retained"), panelText("fa", "connection_inspection_retained"))
		fmt.Fprintln(c.out, panelText(c.lang, member.Inspection.State))
		actions = append([]string{"resume"}, actions...)
	}
	action, err := c.choice("Member action", "عملیات عضو", actions, "cancel")
	if err != nil {
		return err
	}
	switch action {
	case "diagnosis":
		return c.connectionRequest("diagnosis", nil, controller.DoctorQuery{Selection: sel}, nil)
	case "inspect":
		sel.ID, sel.Lifecycle = diagnostic.NewRequestID(), true
		raw, err := json.Marshal(sel)
		if err != nil {
			return err
		}
		return c.dispatch(consoleAction{action: "inspect", confirm: true}, []string{"-socket", c.socket}, raw)
	case "resume":
		var job controller.Job
		id := member.Inspection.ID
		if err = c.connectionRequest("job", []string{"-id", id}, nil, &job); err != nil {
			return err
		}
		// Resume only this displayed Job. The ordinary native preview
		// and Agent independently recheck all ownership/selection proof.
		if job.Command.ID != id || job.Command.Node != sel.Node || job.Command.Resource.Key() != sel.Resource || job.Command.Fence != sel.Fence || job.Command.Epoch != sel.Epoch || job.Command.WriterGeneration != sel.WriterGeneration || job.Command.Action != "inspect" || job.Command.InstanceLifecycle == nil {
			return errors.New("retained inspection no longer matches selected member")
		}
		if job.State != "verified" || job.Receipt == nil || job.Receipt.LocalAuthority {
			return c.show(job)
		}
		modes := []string{"action", "cancel"}
		if configurationAvailable(job) {
			modes = append([]string{"edit"}, modes...)
		}
		mode, err := c.choice("Manage inspected member", "مدیریت عضو بررسی‌شده", modes, "cancel")
		if err != nil || mode == "cancel" {
			return err
		}
		return c.guidedInstanceFromJob(job, id, mode)
	}
	return nil
}

func (c *operatorConsole) guidedConnectionDetail() error {
	kind, err := c.choice("Connection type", "نوع اتصال", []string{"group", "workflow"}, "workflow")
	if err != nil {
		return err
	}
	id, err := c.required("Connection ID", "شناسه اتصال", "")
	if err != nil {
		return err
	}
	var detail controller.ConnectionDetail
	if err = c.connectionRequest("connection-detail", nil, controller.ConnectionSelection{Kind: kind, ID: id}, &detail); err != nil {
		return err
	}
	if err = c.show(detail); err != nil {
		return err
	}
	if kind == "workflow" {
		options := []string{"rename", "cancel"}
		if len(connectionNativeMembers(detail)) != 0 {
			options = append([]string{"manage"}, options...)
		}
		if detail.Progress != nil && detail.Progress.State != "retired" {
			options = append([]string{"retire"}, options...)
			if detail.Progress.State != "deleting" && detail.Progress.State != "delete_blocked" {
				options = append([]string{"delete"}, options...)
			} else {
				c.line(panelText("en", "connection_delete_progress_notice"), panelText("fa", "connection_delete_progress_notice"))
				var status controller.CreationOwnerStatus
				if err = c.connectionRequest("creation-status", []string{"-id", detail.ID}, nil, &status); err == nil {
					if err = c.show(status.History.Deletion); err != nil {
						return err
					}
					if detail.Progress.State == "delete_blocked" {
						options = append([]string{"retry"}, options...)
					}
				} else {
					return err
				}
			}
		}
		action, e := c.choice("Connection action", "عملیات اتصال", options, "cancel")
		if e != nil {
			return e
		}
		switch action {
		case "manage":
			return c.guidedConnectionMember(detail)
		case "rename":
			name, err := c.required("Connection name", "نام اتصال", detail.Name)
			if err != nil {
				return err
			}
			return c.confirmConnectionGroup(controller.ConnectionChange{Kind: "workflow", ID: id, CatalogEdit: controller.CatalogEdit{WriterGeneration: detail.CurrentWriterGeneration, ExpectedRevision: detail.NameRevision}, ConnectionDocument: controller.ConnectionDocument{Name: name}})
		case "delete", "retry":
			return c.guidedWorkflowDelete(detail)
		case "retire":
			return c.guidedWorkflowRetirement(detail)
		default:
			return nil
		}
	}
	if detail.Group == nil || detail.Group.Revision != detail.CurrentRevision {
		return nil
	}
	choices := []string{"yes", "no"}
	if len(connectionNativeMembers(detail)) != 0 {
		choices = append(choices, "manage")
	}
	edit, err := c.choice("Edit association metadata or manage member?", "ویرایش ارتباط منطقی یا مدیریت عضو؟", choices, "no")
	if err == nil && edit == "manage" {
		return c.guidedConnectionMember(detail)
	}
	if err != nil || edit == "no" {
		return err
	}
	name, err := c.required("Name", "نام", detail.Group.Name)
	if err != nil {
		return err
	}
	retired := "no"
	if detail.Group.Retired {
		retired = "yes"
	}
	retired, err = c.choice("Retire logical association?", "بازنشستگی ارتباط منطقی؟", []string{"yes", "no"}, retired)
	if err != nil {
		return err
	}
	group := controller.ConnectionChange{ID: id, CatalogEdit: controller.CatalogEdit{WriterGeneration: detail.CurrentWriterGeneration, ExpectedRevision: detail.Group.Revision}, ConnectionDocument: detail.Group.ConnectionDocument}
	group.Name, group.Retired = name, retired == "yes"
	return c.confirmConnectionGroup(group)
}

func (c *operatorConsole) guidedConnectionCorrection() error {
	id, err := c.required("Workflow ID", "شناسه گردش کار", "")
	if err != nil {
		return err
	}
	var status controller.CreationOwnerStatus
	if err = c.connectionRequest("creation-status", []string{"-id", id}, nil, &status); err != nil {
		return err
	}
	if status.Plan.Origin != "local-owner" || !status.CanRetryRejected() {
		return errors.New("select a correctable local-owner workflow")
	}
	draft := controller.CreationCorrectionDraft{WorkflowID: id, ExpectedPlanRevision: status.Plan.Revision, ExpectedStageRevision: status.History.Revision}
	editFields := false
	for _, child := range connectionRejected(&status) {
		if err = c.show(child.Job); err != nil {
			return err
		}
		path, e := c.ask("/edit: correct endpoint fields; JSON path: advanced edit; blank: retry unchanged", "/edit: اصلاح فیلدهای اتصال؛ مسیر JSON: اصلاح پیشرفته؛ خالی: تلاش بدون تغییر", "")
		if e != nil {
			return e
		}
		change := controller.CreationOperationChange{OperationID: child.Reference.ID}
		if path == "/edit" {
			editFields = true
		} else if path != "" {
			raw, e := consoleReadDocument(path)
			if e != nil {
				return e
			}
			var resource protocol.Resource
			if e = decodeConfig(bytes.NewReader(raw), &resource); e != nil {
				return e
			}
			change.Resource = &resource
		}
		draft.Operations = append(draft.Operations, change)
	}
	if len(draft.Operations) == 0 {
		return errors.New("no rejected members in current stage")
	}
	if editFields {
		// One form across the rejected and still unadmitted members.
		// Explicit peer edits are possible without overwriting a
		// previously verified endpoint or guessing topology.
		values := url.Values{}
		c.line(panelText("en", "connection_correct_fields_help"), panelText("fa", "connection_correct_fields_help"))
		for _, member := range correctionMembers(&status) {
			alreadyEdited := false
			for _, change := range draft.Operations {
				if change.OperationID == member.Command.ID && change.Resource != nil {
					alreadyEdited = true
					break
				}
			}
			if alreadyEdited {
				continue
			}
			fmt.Fprintln(c.out, member.Command.Node, member.Command.Resource.Key())
			for _, f := range member.Fields {
				en, fa := panelText("en", f.Label), panelText("fa", f.Label)
				if f.Index != 0 {
					en, fa = fmt.Sprintf("%s (%d)", en, f.Index), fmt.Sprintf("%s (%d)", fa, f.Index)
				}
				value, e := c.ask(en, fa, f.Value)
				if e != nil {
					return e
				}
				if value == "/clear" {
					value = ""
				}
				values.Set(f.Name, value)
			}
		}
		if err = applyCorrectionFields(&status, &draft, values); err != nil {
			return err
		}
	}
	return c.reviewConnection("creation-correction-preview", draft, id)
}

func (c *operatorConsole) guidedPlainSTLAdvanced(v url.Values, side string, gre bool) error {
	fallback := "native-default"
	if side != "" {
		fmt.Fprintln(c.out, panelText(c.lang, "node_"+side))
		fallback = "shared"
	}
	mode, err := c.choice("MTU policy", "سیاست MTU", []string{fallback, "auto", "unmanaged", "manual"}, fallback)
	if err != nil {
		return err
	}
	if mode != fallback {
		v.Set(stlFieldName("mtu_mode", side), mode)
	}
	if mode == "manual" {
		n, e := c.ask("MTU bytes", "MTU برحسب بایت", "")
		if e != nil {
			return e
		}
		v.Set(stlFieldName("mtu_bytes", side), n)
	}
	queue, err := c.choice("TX Queue", "TX Queue", []string{"default", "managed", "unmanaged"}, "default")
	if err != nil {
		return err
	}
	if queue != "default" {
		v.Set(stlFieldName("tx_queue_mode", side), queue)
	}
	if queue == "managed" {
		n, e := c.ask("Queue packets", "تعداد بسته‌های صف", "")
		if e != nil {
			return e
		}
		v.Set(stlFieldName("tx_queue_packets", side), n)
	}
	if gre {
		for _, key := range []string{"ttl", "tos"} {
			x, e := c.ask("GRE "+key, "GRE "+key, "")
			if e != nil {
				return e
			}
			v.Set(stlFieldName("gre_"+key, side), x)
		}
		for _, key := range []string{"disable_pmtud", "checksum", "sequence"} {
			x, e := c.choice("GRE "+key, "GRE "+key, []string{"default", "yes", "no"}, "default")
			if e != nil {
				return e
			}
			if x != "default" {
				v.Set(stlFieldName("gre_"+key, side), x)
			}
		}
	}
	return nil
}

func (c *operatorConsole) guidedBackhaulOptions(v url.Values, mode, role string) error {
	for _, field := range backhaulFormFields(mode, role) {
		label := role + " / " + field.Name
		var value string
		var err error
		if field.Type == "boolean" {
			value, err = c.choice(label, label, []string{"default", "true", "false"}, "default")
			if value == "default" {
				value = ""
			}
		} else {
			value, err = c.ask(label, label, "")
		}
		if err != nil {
			return err
		}
		v.Set(field.Key, value)
	}
	return nil
}

func (c *operatorConsole) guidedWorkflowRetirement(detail controller.ConnectionDetail) error {
	choose, err := c.choice("Review logical retirement?", "بررسی بازنشستگی ارتباط منطقی؟", []string{"yes", "no"}, "no")
	if err != nil || choose == "no" {
		return err
	}
	sel := controller.ConnectionRetirementSelection{WorkflowID: detail.ID, PlanRevision: detail.Progress.PlanRevision, StageRevision: detail.Progress.StageRevision, WriterGeneration: detail.CurrentWriterGeneration}
	var review controller.ConnectionRetirementReview
	if err = c.connectionRequest("connection-retirement-preview", nil, sel, &review); err != nil {
		return err
	}
	if err = c.show(review); err != nil {
		return err
	}
	c.line(panelText("en", "connection_retirement_notice"), panelText("fa", "connection_retirement_notice"))
	options := []string{controller.ConnectionRetirementDetach, "cancel"}
	if review.CleanupVerified {
		c.line(panelText("en", "connection_retirement_clean"), panelText("fa", "connection_retirement_clean"))
		options = append([]string{controller.ConnectionRetirementCleanup}, options...)
	} else {
		c.line(panelText("en", "connection_retirement_incomplete"), panelText("fa", "connection_retirement_incomplete"))
	}
	mode, err := c.choice("Retirement mode", "شیوهٔ بازنشستگی", options, "cancel")
	if err != nil || mode == "cancel" {
		return err
	}
	if err = c.confirm(panelText("en", "connection_retirement_confirm"), panelText("fa", "connection_retirement_confirm")); err != nil {
		return err
	}
	return c.connectionRequest("connection-retirement-confirm", nil, controller.ConnectionRetirementRecord{Review: review, Mode: mode}, nil)
}

func (c *operatorConsole) guidedWorkflowDelete(detail controller.ConnectionDetail) error {
	sel := controller.ConnectionRetirementSelection{WorkflowID: detail.ID, PlanRevision: detail.Progress.PlanRevision, StageRevision: detail.Progress.StageRevision, WriterGeneration: detail.CurrentWriterGeneration}
	var review controller.ConnectionDeleteReview
	if err := c.connectionRequest("connection-delete-preview", nil, sel, &review); err != nil {
		return err
	}
	if err := c.show(review); err != nil {
		return err
	}
	notice, confirm := "connection_delete_notice", "connection_delete_confirm"
	if review.RetryOf != "" {
		notice, confirm = "connection_delete_retry_notice", "connection_delete_retry_confirm"
	}
	c.line(panelText("en", notice), panelText("fa", notice))
	if err := c.confirm(panelText("en", confirm), panelText("fa", confirm)); err != nil {
		return err
	}
	if err := c.connectionRequest("connection-delete-confirm", nil, review, nil); err != nil {
		return err
	}
	c.line(panelText("en", "connection_delete_confirmed"), panelText("fa", "connection_delete_confirmed"))
	return nil
}
