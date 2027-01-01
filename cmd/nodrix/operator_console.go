package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// The console is a local presentation of the existing typed consumers.
// The selected socket's real peer credentials remain authoritative.
type operatorConsole struct {
	ctx                context.Context
	in                 *bufio.Reader
	out                io.Writer
	lang, role, socket string
	full, color        bool
	lastLocalResponse  string
	requireNewline     bool // Standalone guided recovery must never accept an incomplete answer.
	localRoles         operatorLocalRoles
}

var errConsoleBack = errors.New("return to menu")

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

func operatorTerminal() bool {
	return isTerminal(os.Stdin) && isTerminal(os.Stdout)
}

func (c *operatorConsole) tr(en, fa string) string {
	if c.lang == "fa" {
		return fa
	}
	return en
}

func (c *operatorConsole) line(en, fa string) {
	fmt.Fprintln(c.out, c.tr(en, fa))
}

func buildRevision() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" {
				return setting.Value
			}
		}
		if info.Main.Version != "" {
			return info.Main.Version
		}
	}
	return "(devel)"
}

func (c *operatorConsole) apiState() (string, string) {
	switch c.lastLocalResponse {
	case "received":
		return c.tr("last request succeeded", "آخرین درخواست موفق بود"), "32"
	case "failed":
		return c.tr("last request failed", "آخرین درخواست ناموفق بود"), "31"
	case "rejected":
		return c.tr("last request rejected", "آخرین درخواست رد شد"), "33"
	case "unknown":
		return c.tr("submission unknown", "نتیجه ارسال نامشخص"), "33"
	}
	return c.tr("not observed", "هنوز بررسی نشده"), ""
}

func (c *operatorConsole) details() {
	fmt.Fprintln(c.out, c.tr("Build:", "نسخه:"), buildRevision())
	if c.role != "" {
		fmt.Fprintln(c.out, c.tr("Role:", "نقش:"), c.role)
	}
	if c.socket != "" {
		fmt.Fprintln(c.out, c.tr("Local socket:", "سوکت محلی:"), strconv.Quote(c.socket))
		state, _ := c.apiState()
		fmt.Fprintln(c.out, c.tr("Local API:", "API محلی:"), state)
	}
}

func (c *operatorConsole) heading(en, fa string) string {
	title := "NODRIX  |  " + c.tr(en, fa)
	if !c.full {
		fmt.Fprintln(c.out, title)
		c.details()
		fmt.Fprintln(c.out, strings.Repeat("-", 32))
		return ""
	}
	rev := buildRevision()
	if protocol.ValidDigest(rev) || len(rev) == 40 {
		rev = rev[:8]
	}
	meta := rev + "  /info"
	if c.role != "" {
		meta = c.role + "  " + meta
	}
	fmt.Fprint(c.out, "\x1b[2J\x1b[H")
	fmt.Fprintln(c.out, terminalStatusLabel("NODRIX", "36", c.color)+"  |  "+c.tr(en, fa))
	fmt.Fprintln(c.out, meta)
	header := title + "\n" + meta
	if c.socket != "" {
		state, color := c.apiState()
		status := "API · " + state
		fmt.Fprintln(c.out, terminalStatusLabel(status, color, c.color && color != ""))
		header += "\n" + status
	}
	return header
}

func (c *operatorConsole) warning(en, fa string) {
	fmt.Fprintln(c.out, terminalStatusLabel(c.tr(en, fa), "33", c.color))
}

// One read at a time. Context cancellation ends this console, rather than
// leaving a second prompt consuming the same terminal. EOF without a
// choice is a clean exit; a complete last line is still a valid choice.
func (c *operatorConsole) ask(en, fa, fallback string) (string, error) {
	return c.readAnswer(en, fa, fallback, false)
}

// A truncated final line is never consent, including the separate
// reconciliation prompt on a recovery resume.
func (c *operatorConsole) readAnswer(en, fa, fallback string, confirmation bool) (string, error) {
	if err := c.ctx.Err(); err != nil {
		return "", err
	}
	prompt := c.tr(en, fa)
	if fallback != "" {
		prompt += " [" + strconv.Quote(fallback) + "]"
	}
	prompt += ": "
	if n, err := io.WriteString(c.out, prompt); err != nil {
		return "", err
	} else if n != len(prompt) {
		return "", io.ErrShortWrite
	}
	type result struct {
		value string
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := c.in.ReadString('\n')
		if confirmation && errors.Is(err, io.EOF) && len(v) != 0 {
			err = io.ErrUnexpectedEOF
		} else if errors.Is(err, io.EOF) && len(v) != 0 && !c.requireNewline {
			err = nil
		}
		ch <- result{strings.TrimSpace(v), err}
	}()
	select {
	case <-c.ctx.Done():
		return "", c.ctx.Err()
	case r := <-ch:
		if err := c.ctx.Err(); err != nil {
			return "", err
		}
		if r.err != nil {
			return "", r.err
		}
		if r.value == "/back" {
			return "", errConsoleBack
		}
		if r.value == "" {
			return fallback, nil
		}
		return r.value, nil
	}
}

func (c *operatorConsole) required(en, fa, fallback string) (string, error) {
	for {
		v, err := c.ask(en, fa, fallback)
		if err != nil {
			return "", err
		}
		if v != "" {
			return v, nil
		}
		c.warning("A value is required; /back returns to the menu.", "مقدار لازم است؛ برای بازگشت /back را وارد کنید.")
	}
}

func (c *operatorConsole) yesNo(en, fa string) (bool, error) {
	for {
		v, err := c.readAnswer(en+" (yes/no)", fa+" (بله/خیر یا yes/no)", "no", true)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(v) {
		case "yes", "بله":
			return true, c.ctx.Err()
		case "no", "خیر":
			return false, nil
		default:
			c.warning("Choose yes or no.", "بله یا خیر را انتخاب کنید.")
		}
	}
}

func (c *operatorConsole) confirm(en, fa string) error {
	yes, err := c.yesNo(en, fa)
	if err != nil {
		return err
	}
	if !yes {
		c.line("Canceled; no new action requested.", "لغو شد؛ عملیات جدیدی درخواست نشد.")
		return errConsoleBack
	}
	return nil
}

func consoleNumber(v string) (int, error) {
	v = strings.Map(func(r rune) rune {
		if r >= '۰' && r <= '۹' {
			return '0' + r - '۰'
		}
		if r >= '٠' && r <= '٩' {
			return '0' + r - '٠'
		}
		return r
	}, v)
	return strconv.Atoi(v)
}

func (c *operatorConsole) show(v any) error {
	return emitRecovery(c.out, v)
}

func (c *operatorConsole) noteLocalResponse(err error) {
	if err == nil {
		c.lastLocalResponse = "received"
		return
	}
	var failure *opsFailure
	if !errors.As(err, &failure) {
		return
	} // Argument or document errors precede transport.
	switch failure.outcome {
	case "request_rejected":
		c.lastLocalResponse = "rejected"
	case "submission_unknown":
		c.lastLocalResponse = "unknown"
	default:
		c.lastLocalResponse = "failed"
	}
}

func (c *operatorConsole) result(raw []byte, err error) {
	if len(raw) != 0 {
		var pretty bytes.Buffer
		if json.Indent(&pretty, raw, "", "  ") == nil {
			fmt.Fprintln(c.out, pretty.String())
		} else {
			// Incomplete/unexpected output must not send control sequences
			// to the terminal or be mistaken for a complete JSON result.
			fmt.Fprintln(c.out, strconv.QuoteToGraphic(string(raw)))
		}
	}
	if err != nil {
		fmt.Fprintln(c.out, terminalStatusLabel(c.tr("Operation did not complete:", "عملیات کامل نشد:"), "31", c.color), diagnostic.Describe(err).String())
		var failure *opsFailure
		if errors.As(err, &failure) {
			fmt.Fprintln(c.out, "outcome:", failure.outcome)
			if failure.status != 0 {
				fmt.Fprintln(c.out, "HTTP", failure.status)
			}
			if failure.requestID != "" {
				fmt.Fprintln(c.out, "request_id:", failure.requestID)
			}
			switch {
			case failure.outcome == "submission_unknown":
				c.warning("Inspect the retained operation ID before retrying.", "پیش از تلاش مجدد، شناسه عملیات ثبت‌شده را بررسی کنید.")
			case failure.status == 0:
				c.warning("Check the service, local socket and its permissions (/info).", "سرویس، مسیر سوکت و مجوز آن را بررسی کنید (/info).")
			case failure.status == 401 || failure.status == 403:
				c.warning("Check permissions for the selected account.", "مجوز حساب انتخاب‌شده را بررسی کنید.")
			case failure.outcome == "request_rejected":
				c.warning("Check the selected record and request fields.", "رکورد و مقادیر درخواست را بررسی کنید.")
			}
		}
	} else {
		c.line("Response received. Inspect actual state; admission is not execution.", "پاسخ دریافت شد. وضعیت واقعی را بررسی کنید؛ پذیرش درخواست به معنی اجرا نیست.")
	}
}

type consoleField struct {
	key, en, fa string
	required    bool
}
type consoleAction struct {
	action, en, fa         string
	fields                 []consoleField
	body, confirm, prepare bool
}

var (
	fieldNode         = consoleField{"node", "Node ID", "شناسه Node", true}
	fieldNodeOptional = consoleField{"node", "Node ID (optional)", "شناسه Node (اختیاری)", false}
	fieldID           = consoleField{"id", "Exact record ID", "شناسه دقیق رکورد", true}
	fieldResource     = consoleField{"resource", "Exact resource key", "کلید دقیق منبع", true}
	fieldSearch       = consoleField{"q", "Search (optional)", "جستجو (اختیاری)", false}
	fieldCursor       = consoleField{"cursor", "Continuation cursor (optional)", "نشانگر ادامه (اختیاری)", false}
	fieldLimit        = consoleField{"limit", "Page size (optional)", "اندازه صفحه (اختیاری)", false}
)

func consoleActions(role string) []consoleAction {
	if role == "agent" {
		return []consoleAction{
			{action: "local-capabilities", en: "Local capabilities / status", fa: "قابلیت‌ها و وضعیت محلی"},
			{action: "local-resource", en: "Inspect local engine / tunnel / resource", fa: "مشاهده انجین، تانل یا منبع محلی", fields: []consoleField{fieldResource}},
			{action: "local-probe-definition", en: "Inspect configured probe", fa: "مشاهده Probe پیکربندی‌شده", fields: []consoleField{fieldID}},
			{action: "local-probe", en: "Run configured probe", fa: "اجرای Probe پیکربندی‌شده", fields: []consoleField{fieldID}, confirm: true},
			{action: "local-operation", en: "Apply typed local operation / authority / repair", fa: "عملیات محلی، اختیار یا تعمیر", body: true, confirm: true},
		}
	}
	return []consoleAction{
		{action: "human-accounts", en: "List human accounts", fa: "فهرست حساب‌های انسانی", fields: []consoleField{fieldCursor, fieldLimit}},
		{action: "human-account", en: "Read account and current permissions", fa: "مشاهده حساب و مجوزهای فعلی", fields: []consoleField{fieldID}},
		{action: "human-connections", en: "List selected account's linked connections", fa: "فهرست اتصال‌های وابسته حساب", fields: []consoleField{fieldID, fieldCursor, fieldLimit}},
		{action: "human-account-save", en: "Submit retained account change", fa: "ارسال تغییر ذخیره‌شده حساب", body: true, confirm: true},
		{action: "human-connection-save", en: "Submit retained linked connection change", fa: "ارسال تغییر ذخیره‌شده اتصال وابسته", body: true, confirm: true},
		{action: "access-list", en: "List delegated clients", fa: "فهرست Clientهای مجاز", fields: []consoleField{fieldCursor, fieldLimit}},
		{action: "access-client", en: "Read selected client and grants", fa: "مشاهده Client و مجوزها", fields: []consoleField{fieldID}},
		{action: "access-save", en: "Submit retained client issue / rotation / grant edit", fa: "ارسال درخواست ذخیره‌شده صدور، چرخش یا ویرایش مجوز", body: true, confirm: true},
		{action: "access-revoke", en: "Submit retained client revocation", fa: "ارسال درخواست ذخیره‌شده لغو Client", body: true, confirm: true},
		{action: "overview", en: "Overview", fa: "نمای کلی"},
		{action: "nodes", en: "Nodes", fa: "نودها", fields: []consoleField{fieldSearch, {"group", "Group ID (optional)", "شناسه گروه (اختیاری)", false}, fieldCursor, fieldLimit}},
		{action: "node", en: "Node inventory / management contact", fa: "موجودی نود و ارتباط مدیریتی", fields: []consoleField{fieldNode}},
		{action: "address-review", en: "Review address / DNS references", fa: "بررسی وابستگی‌های آدرس و DNS", fields: []consoleField{fieldNode, {"address", "Current host or IP", "نشانی یا IP فعلی", true}, {"replacement", "Proposed host or IP (optional)", "نشانی یا IP پیشنهادی (اختیاری)", false}, fieldCursor, fieldLimit}},
		{action: "node-metadata-save", en: "Edit selected node labels and groups (prepared document)", fa: "ویرایش برچسب‌ها و گروه‌های نود (سند آماده)", body: true, confirm: true},
		{action: "connections", en: "Connections", fa: "اتصالات", fields: []consoleField{fieldNodeOptional, fieldSearch, {"state", "Association state (active/retired/all; optional)", "وضعیت ارتباط (active/retired/all؛ اختیاری)", false}, fieldCursor, fieldLimit}},
		{action: "creation-status", en: "Exact reviewed workflow status", fa: "وضعیت دقیق گردش کار", fields: []consoleField{fieldID}},
		{action: "creation-confirm", en: "Resume exact retained review", fa: "ارسال مجدد بررسی ذخیره‌شده", body: true, confirm: true},
		{action: "connection-save", en: "Save exact association document", fa: "ذخیره سند دقیق ارتباط منطقی", body: true, confirm: true},
		{action: "services", en: "Logical services and endpoints", fa: "سرویس‌ها و نقاط پایانی منطقی", fields: []consoleField{fieldSearch, fieldCursor, fieldLimit}},
		{action: "service", en: "Read service and exact binding revision", fa: "مشاهده سرویس و نسخه دقیق اتصال", fields: []consoleField{fieldID, {"service-revision", "Revision (optional)", "نسخه (اختیاری)", false}}},
		{action: "service-save", en: "Save service and endpoint bindings (prepared document)", fa: "ذخیره سرویس و اتصال نقاط پایانی (سند آماده)", body: true, confirm: true},
		{action: "capabilities", en: "Node engine capabilities", fa: "قابلیت انجین‌های نود", fields: []consoleField{fieldNode}},
		{action: "resources", en: "Engines / tunnels / service resources", fa: "انجین‌ها، تانل‌ها و منابع سرویس", fields: []consoleField{fieldNodeOptional, fieldSearch, fieldCursor, fieldLimit}},
		{action: "authority", en: "Resource authority", fa: "اختیار منبع", fields: []consoleField{fieldNode, fieldResource}},
		{action: "jobs", en: "Operations / jobs", fa: "عملیات و کارها", fields: []consoleField{fieldNodeOptional, fieldSearch, {"state", "Job state (optional)", "وضعیت عملیات (اختیاری)", false}, fieldCursor, fieldLimit}},
		{action: "job", en: "Exact job / receipt", fa: "کار و رسید دقیق", fields: []consoleField{fieldID}},
		{action: "cancel-measurement", en: "Cancel selected measurement", fa: "لغو اندازه‌گیری انتخابی", fields: []consoleField{fieldID}, confirm: true},
		{action: "preview", en: "Preview typed operation and optionally submit", fa: "پیش‌نمایش و ارسال اختیاری عملیات", body: true, prepare: true},
		{action: "submit", en: "Reconcile and submit exact prepared operation", fa: "ارسال دقیق عملیات آماده‌شده", body: true, confirm: true},
		{action: "inspect", en: "Queue selected resource inspection", fa: "درخواست بازرسی منبع", body: true, confirm: true},
		{action: "diagnosis", en: "Tunnel Doctor / contextual diagnosis", fa: "عیب‌یابی تانل", body: true},
		{action: "frp-registration", en: "FRP registration evidence", fa: "شواهد ثبت FRP", body: true},
		{action: "capacity", en: "Node capacity / CPU / RAM", fa: "ظرفیت، پردازنده و حافظه نود", fields: []consoleField{fieldNode, fieldCursor, fieldLimit}},
		{action: "streams", en: "Telemetry streams", fa: "جریان‌های تله‌متری", fields: []consoleField{fieldNode, fieldCursor, fieldLimit}},
		{action: "history", en: "Telemetry history", fa: "تاریخچه تله‌متری", fields: []consoleField{fieldNode, fieldCursor, fieldLimit}},
		{action: "probes", en: "Retained probe observations", fa: "مشاهدات ثبت‌شده Probe", fields: []consoleField{fieldNodeOptional, fieldCursor, fieldLimit}},
		{action: "probe-definition", en: "Exact probe definition", fa: "تعریف دقیق Probe", fields: []consoleField{fieldNode, fieldID}},
		{action: "probe-health", en: "Selected probe health", fa: "سلامت Probe انتخاب‌شده", fields: []consoleField{fieldNode, fieldID}},
		{action: "probe-definitions", en: "Probe definitions", fa: "تعریف Probeها", fields: []consoleField{fieldNodeOptional, fieldCursor, fieldLimit}},
		{action: "incidents", en: "Incidents", fa: "رخدادها", fields: []consoleField{fieldNodeOptional, fieldCursor, fieldLimit}},
		{action: "alert-configuration", en: "Notification configuration", fa: "تنظیمات اعلان"},
		{action: "alert-deliveries", en: "Notification deliveries", fa: "ارسال اعلان‌ها", fields: []consoleField{fieldCursor, fieldLimit}},
		{action: "path-runs", en: "Path qualification history", fa: "تاریخچه ارزیابی مسیر", fields: []consoleField{fieldNodeOptional, fieldSearch, fieldCursor, fieldLimit}},
		{action: "path-run", en: "Exact path result", fa: "نتیجه دقیق مسیر", fields: []consoleField{fieldID}},
		{action: "tunnel-quality", en: "Tunnel quality and stability", fa: "کیفیت و پایداری تونل‌ها", body: true},
		{action: "path-rank", en: "Compare retained path evidence", fa: "مقایسه شواهد مسیرها", body: true},
		{action: "path-submit", en: "Queue typed path qualification", fa: "درخواست ارزیابی مسیر", body: true, confirm: true},
		{action: "path-submit-prepared", en: "Submit retained prepared path", fa: "ارسال مسیر آماده‌شده ذخیره‌شده", body: true, confirm: true},
		{action: "path-cancel", en: "Cancel selected path run", fa: "لغو اجرای مسیر", fields: []consoleField{fieldID}, confirm: true},
		{action: "route-plan", en: "Route transition plan status", fa: "وضعیت برنامه تغییر مسیر", fields: []consoleField{fieldID}},
		{action: "route-plan-prepare", en: "Prepare typed route transition", fa: "آماده‌سازی تغییر مسیر", body: true, confirm: true},
		{action: "route-plan-submit", en: "Submit exact route transition", fa: "ارسال تغییر مسیر دقیق", body: true, confirm: true},
		{action: "route-plan-cancel", en: "Cancel selected route plan", fa: "لغو برنامه مسیر", fields: []consoleField{fieldID}, confirm: true},
		{action: "register", en: "Register prepared node identity", fa: "ثبت هویت آماده‌شده نود", body: true, confirm: true},
		{action: "revoke", en: "Revoke selected node enrollment", fa: "لغو ثبت نود انتخابی", fields: []consoleField{fieldNode}, confirm: true},
		{action: "agent-update", en: "Queue typed Agent update", fa: "درخواست به‌روزرسانی Agent", body: true, confirm: true},
		{action: "agent-update-status", en: "Agent update status", fa: "وضعیت به‌روزرسانی Agent", fields: []consoleField{fieldID}},
	}
}

func (c *operatorConsole) chooseSocket() error {
	for {
		role, err := c.required("Role: controller or agent", "نقش: controller یا agent", c.role)
		if err != nil {
			return err
		}
		if role != "controller" && role != "agent" {
			c.warning("Choose controller or agent.", "controller یا agent را انتخاب کنید.")
			continue
		}
		def := "/run/nodrix-" + role + "/api.sock"
		if role == c.role && c.socket != "" {
			def = c.socket
		}
		for {
			sock, err := c.required("Selected local Unix socket", "سوکت یونیکس محلی", def)
			if err != nil {
				return err
			}
			if filepath.IsAbs(sock) {
				c.role, c.socket = role, sock
				c.lastLocalResponse = ""
				return nil
			}
			c.warning("Use an absolute socket path.", "مسیر مطلق سوکت را وارد کنید.")
		}
	}
}

func consoleReadDocument(path string) ([]byte, error) {
	f, err := openConfig(path)
	if err != nil {
		return nil, diagnostic.Wrap("console.input", err)
	}
	defer f.Close()
	var raw json.RawMessage
	if err = decodeConfig(f, &raw); err != nil {
		return nil, diagnostic.Wrap("console.input", err)
	}
	return raw, nil
}

func (c *operatorConsole) ops(a consoleAction) error {
	args := []string{"-socket", c.socket}
	for _, field := range a.fields {
		v, err := c.field(field, "", a.action)
		if err != nil {
			return err
		}
		if v != "" {
			args = append(args, "-"+field.key, v)
		}
	}
	var raw []byte
	if a.body {
		for {
			path, err := c.checked("Protected typed JSON document path", "مسیر سند JSON ساخت‌یافته و محافظت‌شده", "", true, filepath.IsAbs, "Use an absolute local path.", "مسیر محلی مطلق را وارد کنید.")
			if err != nil {
				return err
			}
			raw, err = consoleReadDocument(path)
			if err == nil {
				break
			}
			c.inputError(err)
		}
		fmt.Fprintln(c.out, "SHA256:", protocol.Digest(raw))
	}
	return c.dispatch(a, args, raw)
}

func (c *operatorConsole) dispatch(a consoleAction, args []string, raw []byte) error {
	return c.dispatchChecked(a, args, raw, nil)
}

func (c *operatorConsole) dispatchChecked(a consoleAction, args []string, raw []byte, check func(protocol.Command) error) error {
	if a.confirm {
		fmt.Fprintln(c.out, "action:", a.action)
		for _, v := range args[2:] {
			fmt.Fprintln(c.out, strconv.Quote(v))
		}
		if err := c.confirm("Request this selected operation?", "عملیات انتخاب‌شده درخواست شود؟"); err != nil {
			return err
		}
	}
	var result, messages bytes.Buffer
	err := runOpsCommand(c.ctx, append(args, a.action), bytes.NewReader(raw), &result, &messages)
	c.noteLocalResponse(err)
	if err == nil {
		if c.full && !a.prepare && !a.confirm && c.readSummary(a.action, result.Bytes()) {
			return c.summaryPrompt(a.action, result.Bytes())
		}
		if !c.full {
			c.operationSummary(a.action, result.Bytes())
		}
	}
	c.result(result.Bytes(), err)
	if err != nil || !a.prepare {
		return nil
	}
	// Send only the exact successful server-prepared command, never the
	// original draft or a new generated operation identity. Reject a
	// malformed/truncated success response before asking for submission.
	var command protocol.Command
	if err = decodeConfig(bytes.NewReader(result.Bytes()), &command); err != nil {
		return diagnostic.Wrap("console.preview", err)
	}
	if err = command.Validate(); err != nil {
		return diagnostic.Wrap("console.preview", err)
	}
	if check != nil {
		if err = check(command); err != nil {
			return err
		}
	}
	prepared := append([]byte(nil), result.Bytes()...)
	if err = c.retainPrepared(prepared, "command.json"); err != nil {
		return err
	}
	if err = c.confirm("Submit this exact prepared operation?", "همین عملیات آماده‌شده ارسال شود؟"); err != nil {
		return err
	}
	result.Reset()
	err = runOpsCommand(c.ctx, append(args, "submit"), bytes.NewReader(prepared), &result, &messages)
	c.noteLocalResponse(err)
	c.result(result.Bytes(), err)
	return nil
}

func (c *operatorConsole) retainPrepared(prepared []byte, member string) error {
	destination, err := c.optionalAbsolute("Optional new private directory to retain exact prepared command", "پوشه خصوصی جدید اختیاری برای ذخیره عملیات دقیق آماده‌شده")
	if err != nil {
		return err
	}
	if destination != "" {
		published, e := privatefs.Publish(c.ctx, destination, "console.prepared", ".nodrix-prepared-", func(root *os.Root, _ string) error {
			return privatefs.WriteFile(root, member, 0600, func(w io.Writer) error { _, e := w.Write(prepared); return e })
		})
		if published {
			fmt.Fprintln(c.out, "prepared:", strconv.Quote(filepath.Join(destination, member)))
		}
		if e != nil {
			return e
		}
	}
	return nil
}

func (c *operatorConsole) logs() error {
	fallback := ""
	if c.role != "" {
		fallback = "nodrix-" + c.role + ".service"
	}
	unit, err := c.checked("Exact installed systemd unit", "نام دقیق سرویس نصب‌شده systemd", fallback, true, func(v string) bool { return filepath.Base(v) == v && !strings.ContainsAny(v, "*?[\r\n\t\x00") }, "Use one exact unit name, without paths or wildcards.", "نام دقیق یک سرویس را بدون مسیر یا کاراکتر عام وارد کنید.")
	if err != nil {
		return err
	}
	for {
		since, err := c.ask("Since (e.g. -15min, optional)", "از زمان (مثلاً -15min، اختیاری)", "")
		if err != nil {
			return err
		}
		args := []string{"--unit=" + unit, "--no-pager", "--output=short-iso-precise"}
		if since != "" {
			args = append(args, "--since="+since)
		}
		// Native read-only access; no shell or privilege elevation. The native
		// client enforces its own permissions and existing journal policy.
		cmd := exec.CommandContext(c.ctx, "journalctl", args...)
		cmd.Stdout = c.out
		cmd.Env = append(os.Environ(), "LC_MESSAGES=C")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err = cmd.Run(); err != nil {
			if since != "" && strings.HasPrefix(stderr.String(), "Failed to parse timestamp:") {
				c.warning("Invalid time. Try -15min or leave empty.", "زمان نامعتبر است. ‎-15min وارد کنید یا خالی بگذارید.")
				continue
			}
			return diagnostic.WithDetail("console.journalctl", "system", c.tr("Cannot read logs. Check the unit, time and journal permissions.", "خواندن لاگ ممکن نشد. سرویس، زمان و مجوز journal را بررسی کنید."), err)
		}
		return nil
	}
}

func (c *operatorConsole) menu(installOnly bool) error {
	page := 0
	for {
		if err := c.ctx.Err(); err != nil {
			return err
		}
		if installOnly {
			return c.installMenu()
		}
		setup := []string{
			c.tr("1. Installation & setup", "1. نصب و راه‌اندازی"),
			c.tr("2. Select Controller / Agent socket", "2. انتخاب سوکت Controller یا Agent"),
		}
		daily := []string{
			c.tr("3. Operations and monitoring", "3. عملیات و مانیتورینگ"),
			c.tr("4. Native service logs", "4. لاگ سرویس‌های بومی"),
			c.tr("5. Backup and recovery", "5. پشتیبان‌گیری و بازیابی"),
		}
		if c.role != "" {
			if _, height := c.size(); !c.full || height >= 16 {
				daily[0] = c.tr("Daily tasks", "کارهای روزمره") + "\n" + daily[0]
				setup[0] = c.tr("Setup and preferences", "راه‌اندازی و تنظیمات") + "\n" + setup[0]
			}
			setup, daily = daily, setup
		}
		rows := append(setup, daily...)
		rows = append(rows, c.tr("6. Language (EN / FA)", "6. زبان (EN / FA)"))
		localAgent := c.role == "controller" && c.localRoles.agent.found
		if localAgent {
			rows = append(rows, c.tr("7. Local Agent", "7. Agent محلی"))
		}
		choice, err := c.menuChoice(&page, "Operator console", "کنسول مدیریت", rows, c.tr("0. Exit", "0. خروج"), c.tr("Select (/back to return)", "انتخاب (/back برای بازگشت)"))
		if errors.Is(err, io.EOF) || errors.Is(err, errConsoleBack) || choice == 0 && err == nil {
			return nil
		}
		if err != nil {
			return err
		}
		switch choice {
		case 1:
			err = c.installMenu()
		case 2:
			err = c.chooseSocket()
		case 3:
			if c.socket == "" {
				err = c.chooseSocket()
			}
			if err == nil {
				err = c.operationsMenu()
			}
		case 4:
			err = c.logs()
		case 5:
			err = c.recoveryMenu()
		case 6:
			for {
				var lang string
				lang, err = c.ask("Language: en / fa", "زبان: en / fa", c.lang)
				if err != nil {
					break
				}
				lang = strings.ToLower(lang)
				if lang == "en" || lang == "fa" {
					c.lang = lang
					break
				}
				c.warning("Unknown language. Choose en or fa.", "زبان نامعتبر است. en یا fa وارد کنید.")
			}
		case 7:
			err = c.localAgentMenu()
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		if err != nil && !errors.Is(err, errConsoleBack) {
			c.result(nil, err)
		}
		if (choice == 4 || err != nil) && !errors.Is(err, errConsoleBack) {
			if _, e := c.ask("Enter to return", "برای بازگشت Enter بزنید", ""); e != nil && !errors.Is(e, errConsoleBack) {
				if errors.Is(e, io.EOF) {
					return nil
				}
				return e
			}
		}
	}
}

type consoleGroup struct {
	en, fa  string
	actions []string
}

func consoleGroups(role string) []consoleGroup {
	if role == "agent" {
		return []consoleGroup{
			{"Local status and resources", "وضعیت و منابع محلی", []string{"local-capabilities", "local-resource"}},
			{"Local operations and authority", "عملیات و اختیار محلی", []string{"guided-resource", "local-operation", "guided-wireguard", "guided-instance"}},
			{"Monitoring and probes", "مانیتورینگ و Probe", []string{"local-probe-definition", "local-probe"}},
		}
	}
	return []consoleGroup{
		{"Overview and nodes", "نمای کلی و نودها", []string{"overview", "nodes", "node", "capabilities", "guided-registration", "register", "revoke", "node-metadata-save", "address-review"}},
		{"Connections", "اتصالات", []string{"connections", "guided-connection", "guided-connection-detail", "guided-connection-correction", "creation-status", "creation-confirm", "connection-save"}},
		{"Operations and jobs", "عملیات و کارها", []string{"jobs", "job", "cancel-measurement", "agent-update", "agent-update-status"}},
		{"Monitoring and Doctor", "مانیتورینگ و عیب‌یابی", []string{"diagnosis", "frp-registration", "capacity", "streams", "history", "probes", "probe-definitions", "incidents", "alert-configuration", "alert-deliveries", "guided-probe", "probe-definition", "probe-health"}},
		{"Users, permissions and API / MCP access", "کاربران، مجوزها و دسترسی API / MCP", []string{"human-accounts", "human-account", "human-connections", "human-account-save", "human-connection-save", "access-list", "access-client", "guided-access", "access-save", "access-revoke"}},
		{"Paths and transitions", "مسیرها و تغییر مسیر", []string{"path-runs", "path-run", "tunnel-quality", "path-rank", "path-submit", "path-cancel", "route-plan", "route-plan-prepare", "route-plan-submit", "route-plan-cancel", "guided-path", "path-submit-prepared"}},
		{"Resources and services", "منابع و سرویس‌ها", []string{"resources", "authority", "guided-resource", "preview", "submit", "inspect", "services", "service", "service-save", "guided-instance"}},
	}
}

func (c *operatorConsole) operationsMenu() error {
	actions := map[string]consoleAction{}
	for _, a := range consoleActions(c.role) {
		actions[a.action] = a
	}
	groups := consoleGroups(c.role)
	page := 0
	for {
		var rows []string
		for i, g := range groups {
			rows = append(rows, fmt.Sprintf("%d. %s", i+1, c.tr(g.en, g.fa)))
		}
		n, err := c.menuChoice(&page, "Operations and monitoring", "عملیات و مانیتورینگ", rows, c.tr("0. Back", "0. بازگشت"), c.tr("Select", "انتخاب"))
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		g := groups[n-1]
		err = c.actionMenu(g, actions)
		if err != nil && !errors.Is(err, errConsoleBack) {
			return err
		}
	}
}

func (c *operatorConsole) actionMenu(g consoleGroup, actions map[string]consoleAction) error {
	page := 0
	for {
		var rows []string
		for i, id := range g.actions {
			a := actions[id]
			if id == "guided-connection" {
				a = consoleAction{en: "New connection", fa: "اتصال جدید"}
			} else if id == "guided-connection-detail" {
				a = consoleAction{en: "Connection details / association", fa: "جزئیات اتصال / ارتباط منطقی"}
			} else if id == "guided-connection-correction" {
				a = consoleAction{en: "Correct or retry rejected members", fa: "اصلاح یا تلاش مجدد اعضای ردشده"}
			} else if id == "guided-resource" {
				a = consoleAction{en: "Guided resource operation", fa: "عملیات راهنمای منابع"}
			} else if id == "guided-instance" {
				a = consoleAction{en: "Instance lifecycle (inspect / action)", fa: "چرخه عمر نمونه (بررسی / عملیات)"}
			} else if id == "guided-access" {
				a = consoleAction{en: "Prepare client issue / rotation / edit / revoke", fa: "آماده‌سازی صدور، چرخش، ویرایش یا لغو Client"}
			} else if id == "guided-path" {
				a = consoleAction{en: "Guided path qualification", fa: "ارزیابی مسیر راهنمایی‌شده"}
			} else if id == "guided-probe" {
				a = consoleAction{en: "Prepare native probe definition", fa: "آماده‌سازی تعریف Probe بومی"}
			} else if id == "guided-wireguard" {
				a = consoleAction{en: "Protected local WireGuard workflow", fa: "عملیات محلی محافظت‌شده WireGuard"}
			} else if id == "guided-registration" {
				a = consoleAction{en: "Guided node registration (digests)", fa: "ثبت راهنمای نود (Digestها)"}
			}
			rows = append(rows, fmt.Sprintf("%d. %s", i+1, c.tr(a.en, a.fa)))
		}
		n, err := c.menuChoice(&page, g.en, g.fa, rows, c.tr("0. Back", "0. بازگشت"), c.tr("Select (/back)", "انتخاب (/back)"))
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		id := g.actions[n-1]
		if id == "guided-connection" {
			err = c.guidedConnection()
		} else if id == "guided-connection-detail" {
			err = c.guidedConnectionDetail()
		} else if id == "guided-connection-correction" {
			err = c.guidedConnectionCorrection()
		} else if id == "guided-resource" {
			err = c.guidedResource()
		} else if id == "guided-instance" {
			err = c.guidedInstance()
		} else if id == "guided-access" {
			err = c.guidedAccess()
		} else if id == "guided-path" {
			err = c.guidedPath()
		} else if id == "guided-probe" {
			err = c.guidedProbe()
		} else if id == "guided-wireguard" {
			err = c.guidedWireGuard()
		} else if id == "guided-registration" {
			err = c.guidedRegistration()
		} else {
			err = c.ops(actions[id])
		}
		if errors.Is(err, io.EOF) || c.ctx.Err() != nil {
			return err
		}
		if err != nil && !errors.Is(err, errConsoleBack) {
			c.result(nil, err)
		}
		if errors.Is(err, errConsoleBack) {
			continue
		}
		if _, err = c.ask("Enter to return (/back)", "برای بازگشت Enter بزنید (/back)", ""); err != nil && !errors.Is(err, errConsoleBack) {
			return err
		}
	}
}

func runOperatorConsole(ctx context.Context, args []string, in io.Reader, out io.Writer, interactive, installOnly bool) error {
	return runOperatorConsoleWithRoles(ctx, args, in, out, interactive, installOnly, discoverOperatorLocalRoles("/run", "/etc/systemd/system", "/usr/lib/systemd/system"))
}

func runOperatorConsoleWithRoles(ctx context.Context, args []string, in io.Reader, out io.Writer, interactive, installOnly bool, localRoles operatorLocalRoles) error {
	name := "tui"
	if installOnly {
		name = "install"
	}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(out)
	lang := f.String("lang", "en", "en or fa")
	role := f.String("role", "", "controller or agent")
	socket := f.String("socket", "", "selected absolute local Unix socket")
	plain := f.Bool("plain", false, "line-mode without screen clearing")
	noColor := f.Bool("no-color", false, "disable color")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return diagnostic.Wrap("console.arguments", err)
	}
	if f.NArg() != 0 || (*lang != "en" && *lang != "fa") || (*role != "" && *role != "controller" && *role != "agent") || (*socket != "" && (!filepath.IsAbs(*socket) || *role == "")) {
		return diagnostic.Known("console.arguments", "validation", errors.New("select valid language, role and absolute socket"))
	}
	full := interactive && !*plain && os.Getenv("TERM") != "dumb"
	selectedRole, selectedSocket := localRoles.selectRole(*role, *socket)
	c := operatorConsole{ctx: ctx, in: bufio.NewReader(in), out: out, lang: *lang, role: selectedRole, socket: selectedSocket, full: full, color: full && !*noColor && os.Getenv("NO_COLOR") == "", localRoles: localRoles}
	err := c.menu(installOnly)
	if errors.Is(err, io.EOF) || errors.Is(err, errConsoleBack) {
		return nil
	}
	return err
}
