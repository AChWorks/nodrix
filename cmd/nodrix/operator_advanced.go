package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Use the existing owner-local read contract, never a guessed fence or
// specification digest. The prepared workload carries exact dependencies.
func (c *operatorConsole) resolveDependency(ctx context.Context, node, key string) (protocol.ProbeDependency, error) {
	var d protocol.ProbeDependency
	var out, stderr bytes.Buffer
	err := runOpsCommand(ctx, []string{"-socket", c.socket, "-node", node, "-resource", key, "path-dependency"}, nil, &out, &stderr)
	c.noteLocalResponse(err)
	if err != nil {
		return d, err
	}
	if err = decodeConfig(&out, &d); err != nil {
		return d, err
	}
	if d.Node != node || d.Resource != key {
		return d, errors.New("dependency response changed selected identity")
	}
	return d, d.Validate()
}

func (c *operatorConsole) guidedPath() error {
	v := url.Values{}
	id := diagnostic.NewRequestID()
	v.Set("run_id", id)
	v.Set("plan_id", id)
	v.Set("revision", "1")
	v.Set("window_seconds", "30")
	if err := c.formFields(v,
		consoleField{"run_id", "Run ID", "شناسه اجرا", true},
		consoleField{"plan_id", "Plan ID", "شناسه برنامه", true},
		consoleField{"revision", "Plan revision", "نسخه برنامه", true},
		consoleField{"window_seconds", "Coordination window (seconds)", "پنجره هماهنگی (ثانیه)", true},
		consoleField{"node_a", "Node A", "نود A", true},
		consoleField{"node_b", "Node B", "نود B", true}); err != nil {
		return err
	}
	mode, err := c.choice("Direction", "جهت", []string{"forward", "reverse", "both"}, "both")
	if err != nil {
		return err
	}
	v.Set("mode", mode)
	for _, d := range []struct{ prefix, label, fa string }{{"f", "A to B", "از A به B"}, {"r", "B to A", "از B به A"}} {
		if d.prefix == "f" && mode == "reverse" || d.prefix == "r" && mode == "forward" {
			continue
		}
		c.line(d.label, d.fa)
		f := func(key, en, fa string, required bool) consoleField {
			return consoleField{d.prefix + "_" + key, en, fa, required}
		}
		for k, val := range map[string]string{"port": "5201", "duration": "3", "streams": "1"} {
			v.Set(d.prefix+"_"+k, val)
		}
		if err = c.formFields(v,
			f("sender_address", "Sender numeric IP", "IP فرستنده", true),
			f("sender_interface", "Sender interface (optional)", "اینترفیس فرستنده (اختیاری)", false),
			f("sender_deps", "Sender resource keys (space separated, optional)", "کلید منابع فرستنده (با فاصله، اختیاری)", false),
			f("receiver_address", "Receiver numeric IP", "IP گیرنده", true),
			f("receiver_interface", "Receiver interface (optional)", "اینترفیس گیرنده (اختیاری)", false),
			f("receiver_deps", "Receiver resource keys (space separated, optional)", "کلید منابع گیرنده (با فاصله، اختیاری)", false),
			f("port", "Listener port", "پورت Listener", true)); err != nil {
			return err
		}
		kind, e := c.choice("Transport", "پروتکل", []string{"tcp", "udp"}, "tcp")
		if e != nil {
			return e
		}
		v.Set(d.prefix+"_protocol", kind)
		if err = c.formFields(v,
			f("duration", "Duration (seconds)", "مدت (ثانیه)", true),
			f("streams", "Parallel streams", "تعداد جریان‌ها", true),
			f("rate", "Bitrate per stream in bits/s (optional)", "نرخ هر جریان بر حسب بیت/ثانیه (اختیاری)", false),
			f("payload", "Payload bytes (optional)", "اندازه Payload (اختیاری)", false),
			f("service_entry", "Numeric TCP service entry IP:port (optional)", "نشانی IP:port سرویس TCP (اختیاری)", false)); err != nil {
			return err
		}
		if v.Get(d.prefix+"_service_entry") != "" {
			role, e := c.choice("Connection initiator", "آغازکننده اتصال", []string{"sender", "receiver"}, "sender")
			if e != nil {
				return e
			}
			v.Set(d.prefix+"_connector_role", role)
		}
	}
	fields := map[string]string{}
	for k := range v {
		fields[k] = v.Get(k)
	}
	run, err := parseNativePathForm(c.ctx, fields, c.resolveDependency)
	if err != nil {
		return err
	}
	if err = run.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(run)
	if err != nil {
		return err
	}
	var out, stderr bytes.Buffer
	err = runOpsCommand(c.ctx, []string{"-socket", c.socket, "path-preview"}, bytes.NewReader(raw), &out, &stderr)
	c.noteLocalResponse(err)
	c.result(out.Bytes(), err)
	if err != nil {
		return nil
	}
	var p controller.PreparedPathRun
	if err = decodeConfig(bytes.NewReader(out.Bytes()), &p); err != nil {
		return err
	}
	if p.Intent.Validate() != nil || p.Intent.Fingerprint() != run.Fingerprint() || !protocol.ValidID(p.Epoch) || p.Actor != "local-uid:"+strconv.Itoa(os.Geteuid()) {
		return errors.New("prepared path response differs from selected workload or local actor")
	}
	prepared := bytes.Clone(out.Bytes())
	if err = c.retainPrepared(prepared, "path.json"); err != nil {
		return err
	}
	if err = c.confirm("Submit this exact prepared path workload?", "همین آزمایش مسیر آماده‌شده ارسال شود؟"); err != nil {
		return err
	}
	out.Reset()
	stderr.Reset()
	err = runOpsCommand(c.ctx, []string{"-socket", c.socket, "path-submit-prepared"}, bytes.NewReader(prepared), &out, &stderr)
	c.noteLocalResponse(err)
	c.result(out.Bytes(), err)
	return nil
}

func (c *operatorConsole) guidedProbe() error {
	v := url.Values{"draft_id": {diagnostic.NewRequestID()}, "probe_interval": {"30s"}}
	if err := c.formFields(v, fieldNode, consoleField{"instance", "Probe definition ID", "شناسه تعریف Probe", true}); err != nil {
		return err
	}
	kind, err := c.choice("Probe protocol", "پروتکل Probe", []string{"icmp", "tcp", "udp_echo", "tls", "http", "https", "dns"}, "tcp")
	if err != nil {
		return err
	}
	v.Set("probe_kind", kind)
	layer, err := c.choice("Measurement layer", "لایه اندازه‌گیری", []string{"reachability", "underlay", "overlay", "endpoint", "application"}, "endpoint")
	if err != nil {
		return err
	}
	v.Set("probe_layer", layer)
	if err = c.formFields(v, consoleField{"probe_address", "Numeric target IP", "IP مقصد", true}); err != nil {
		return err
	}
	if kind != "icmp" {
		if err = c.formFields(v, consoleField{"probe_port", "Target port", "پورت مقصد", true}); err != nil {
			return err
		}
	}
	if kind == "tls" || kind == "http" || kind == "https" || kind == "dns" {
		if err = c.formFields(v, consoleField{"probe_host", "Host identity or DNS question", "نام میزبان یا پرسش DNS", kind == "dns"}); err != nil {
			return err
		}
	}
	if kind == "http" || kind == "https" {
		if err = c.formFields(v, consoleField{"probe_http_path", "HTTP path (optional)", "مسیر HTTP (اختیاری)", false}, consoleField{"probe_expected_status", "Expected HTTP status (optional)", "وضعیت HTTP مورد انتظار (اختیاری)", false}); err != nil {
			return err
		}
	}
	if kind == "dns" {
		q, e := c.choice("DNS query type", "نوع پرسش DNS", []string{"A", "AAAA"}, "A")
		if e != nil {
			return e
		}
		v.Set("probe_dns_query", q)
	}
	if err = c.formFields(v,
		consoleField{"probe_interval", "Observation interval (e.g. 30s)", "فاصله مشاهده (مثلاً 30s)", true},
		consoleField{"probe_target_id", "Target ID (optional)", "شناسه مقصد (اختیاری)", false},
		consoleField{"probe_bind_address", "Source bind IP (optional)", "IP مبدأ (اختیاری)", false},
		consoleField{"probe_interface", "Source interface (optional)", "اینترفیس مبدأ (اختیاری)", false}); err != nil {
		return err
	}
	paused, err := c.choice("Initially paused?", "ابتدا متوقف باشد؟", []string{"yes", "no"}, "no")
	if err != nil {
		return err
	}
	v.Set("probe_paused", paused)
	extended, err := c.choice("Add location/object references or exact native dependencies?", "افزودن برچسب مکانی، مرجع یا وابستگی دقیق؟", []string{"yes", "no"}, "no")
	if err != nil {
		return err
	}
	if extended == "yes" {
		for _, side := range []struct{ key, en, fa string }{{"source", "Source", "مبدأ"}, {"target", "Target", "مقصد"}} {
			for _, f := range []struct{ k, en, fa string }{{"group", "group", "گروه"}, {"country", "country", "کشور"}, {"network", "network", "شبکه"}, {"asn", "ASN", "ASN"}} {
				if err = c.formFields(v, consoleField{side.key + "_" + f.k, side.en + " " + f.en + " (optional)", f.fa + " " + side.fa + " (اختیاری)", false}); err != nil {
					return err
				}
			}
		}
		if err = c.formFields(v,
			consoleField{"service_id", "Service ID (optional)", "شناسه سرویس (اختیاری)", false},
			consoleField{"service_revision", "Exact service revision (optional)", "نسخه دقیق سرویس (اختیاری)", false},
			consoleField{"path_id", "Path ID (optional)", "شناسه مسیر (اختیاری)", false},
			consoleField{"path_revision", "Exact path revision (optional)", "نسخه دقیق مسیر (اختیاری)", false}); err != nil {
			return err
		}
		for {
			node, e := c.ask("Dependency node (empty to finish)", "نود وابستگی (خالی برای پایان)", "")
			if e != nil {
				return e
			}
			if node == "" {
				break
			}
			key, e := c.required("Exact resource key", "کلید دقیق منبع", "")
			if e != nil {
				return e
			}
			d, e := c.resolveDependency(c.ctx, node, key)
			if e != nil {
				return e
			}
			for k, val := range probeDependencyFormRow(d) {
				v.Add("extra_"+k, val)
			}
		}
	}
	// Existing managed revision is an explicit selection, not a silent
	// overwrite. Read the retained definition first when editing.
	rev, err := c.ask("Previous probe revision (empty for new definition)", "نسخه قبلی Probe (خالی برای تعریف جدید)", "")
	if err != nil {
		return err
	}
	v.Set("previous_revision", rev)
	if rev != "" && !protocol.ValidDigest(rev) {
		return errors.New("invalid selected previous revision")
	}
	command, err := parseNativeProbeDefinitionForm(&panelOperations{Form: map[string]string{}}, v)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(command)
	if err != nil {
		return err
	}
	var selected *controller.ProbeDefinitionRow
	if rev != "" {
		var row controller.ProbeDefinitionRow
		var out, stderr bytes.Buffer
		err = runOpsCommand(c.ctx, []string{"-socket", c.socket, "-node", command.Node, "-id", command.Resource.Instance, "probe-definition"}, nil, &out, &stderr)
		c.noteLocalResponse(err)
		if err != nil {
			return err
		}
		if err = decodeConfig(&out, &row); err != nil {
			return err
		}
		if row.Node != command.Node || row.ID != command.Resource.Instance || row.PreviousRevision() != rev || row.EditableDefinition() == nil {
			return errors.New("selected probe revision or editable authority changed; inspect current definition")
		}
		selected = &row
	}
	expectedResource, err := json.Marshal(command.Resource)
	if err != nil {
		return err
	}
	return c.dispatchChecked(consoleAction{action: "preview", prepare: true}, []string{"-socket", c.socket}, raw, func(prepared protocol.Command) error {
		actualResource, e := json.Marshal(prepared.Resource)
		if e != nil {
			return e
		}
		if prepared.ID != command.ID || prepared.Node != command.Node || prepared.Action != command.Action || prepared.PreviousProbeRevision != rev || !bytes.Equal(actualResource, expectedResource) || prepared.Actor != "local-uid:"+strconv.Itoa(os.Geteuid()) {
			return errors.New("prepared probe differs from selected definition or local actor")
		}
		if selected != nil && (prepared.Fence != selected.Fence || prepared.Epoch != selected.Epoch || prepared.WriterGeneration != selected.WriterGeneration) {
			return errors.New("selected probe authority changed during preview")
		}
		return nil
	})
}

// Pairing uses the native local Agent/provider workflow. Only paths and
// public projections enter this menu; never read a handoff into the UI.
func (c *operatorConsole) guidedWireGuard() error {
	if c.role != "agent" {
		return errors.New("select the local Agent role")
	}
	cfg, err := c.absPath("Agent configuration", "پیکربندی Agent", "")
	if err != nil {
		return err
	}
	action, err := c.choice("WireGuard action", "عملیات WireGuard", []string{"create", "preview", "import", "resume", "observe", "takeover", "adopt", "release"}, "preview")
	if err != nil {
		return err
	}
	args := []string{"-config", cfg, "-action", action}
	path := func(flag, en, fa string) error {
		p, e := c.absPath(en, fa, "")
		if e == nil {
			args = append(args, "-"+flag, p)
		}
		return e
	}
	switch action {
	case "create":
		if err = path("request", "Public creator request JSON", "درخواست عمومی JSON"); err != nil {
			return err
		}
		if err = path("handoff", "New protected handoff path", "مسیر جدید Handoff محافظت‌شده"); err != nil {
			return err
		}
	case "preview", "import", "resume":
		if err = path("handoff", "Protected local handoff path", "مسیر محلی Handoff محافظت‌شده"); err != nil {
			return err
		}
		if action != "preview" {
			if err = path("review", "Retained public preview JSON", "پیش‌نمایش عمومی ذخیره‌شده JSON"); err != nil {
				return err
			}
		}
	case "observe":
		id, e := c.required("Exact native link ID", "شناسه دقیق Link", "")
		if e != nil {
			return e
		}
		args = append(args, "-link", id)
	default:
		if err = path("resource", "Retained public resource JSON", "منبع عمومی ذخیره‌شده JSON"); err != nil {
			return err
		}
		id, e := c.required("Exact operation ID", "شناسه دقیق عملیات", "")
		if e != nil {
			return e
		}
		fence, e := c.required("Current resource fence", "Fence فعلی منبع", "")
		if e != nil {
			return e
		}
		args = append(args, "-operation", id, "-fence", fence)
	}
	if action != "preview" && action != "observe" {
		fmt.Fprintln(c.out, "action:", action)
		if err = c.confirm("Request selected native local action?", "عملیات بومی محلی انتخاب‌شده انجام شود؟"); err != nil {
			return err
		}
	}
	var out, stderr bytes.Buffer
	err = runWireGuardLocal(c.ctx, args, &out, &stderr)
	c.result(out.Bytes(), err)
	if err != nil || action != "preview" {
		return nil
	}
	if !json.Valid(bytes.TrimSpace(out.Bytes())) {
		return errors.New("invalid native review response")
	}
	return c.retainPrepared(out.Bytes(), "review.json")
}
