package main

import (
	"context"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type dailySettings struct {
	ManagementListen, Version  string
	Machine                    panelMachineStatus
	Build                      *protocol.AgentRuntimeIdentity
	Alerts                     string
	Channels, Routes, Policies int
	EditPanel                  string
}

type panelMachineStatus struct {
	Listen, State, Edit                    string
	Unit, Configuration, Restart, Endpoint string
	API, MCP                               *controller.AccessCall
	machineListenerObservation
}

// Only show a copyable local edit command for an unambiguous installed path.
// No path, command or credential is accepted back from the browser.
func configEditCommand(path string) string {
	if !filepath.IsAbs(path) || strings.IndexFunc(path, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return ""
	}
	command := "sudoedit -- '" + strings.ReplaceAll(path, "'", "'\\''") + "'"
	if unit := selectedControllerUnit(); unit != "" {
		command += "\nsudo systemctl restart " + unit + "\nsudo systemctl is-active " + unit
	}
	return command
}

func selectedControllerUnit() string {
	// Only the packaged unit supplies its expanded name via systemd %n.
	unit := os.Getenv("NODRIX_CONTROLLER_UNIT")
	if name, ok := strings.CutSuffix(unit, ".service"); ok && setupInstanceName.MatchString(name) {
		return unit
	}
	return ""
}

// Use the observed port (including dynamic binds), never the Web Host header.
// Wildcard binds identify no client destination.
func machineEndpoint(listen, bound string) string {
	host, port, err := net.SplitHostPort(bound)
	if err != nil {
		return ""
	}
	if name, _, err := net.SplitHostPort(listen); err == nil && name != "" && net.ParseIP(name) == nil {
		host = name
	}
	if host == "" || net.ParseIP(host).IsUnspecified() {
		host = "HOST"
	}
	return (&url.URL{Scheme: "https", Host: net.JoinHostPort(host, port)}).String()
}

func machineConfig(c *remoteAccessConfig) remoteAccessConfig {
	if c == nil {
		return remoteAccessConfig{}
	}
	return *c
}

func (p *panel) machineStatus() panelMachineStatus {
	v := panelMachineStatus{State: "access_disabled", Unit: selectedControllerUnit(), Configuration: "access_config_unknown"}
	m := p.backup
	if m == nil {
		return v
	}
	m.mu.RLock()
	path := m.path
	active := machineConfig(m.current.config.RemoteAccess)
	if active.Enabled {
		v.Listen = active.Listen
		v.machineListenerObservation = m.machineListener
		switch {
		case v.Stage != "":
			v.State = "daily_listener_failed"
		case v.Bound != "":
			v.State = "daily_listener_bound"
			v.Endpoint = machineEndpoint(v.Listen, v.Bound)
		default:
			v.State = "daily_listener_unknown"
		}
	}
	m.mu.RUnlock()
	v.Edit = configEditCommand(path)
	if m.store != nil {
		v.API, v.MCP = m.store.LastAccessCalls()
	}
	// Compare only the selected section. This does not check the contents
	// of TLS files, apply changes or perform a network probe.
	var disk controllerConfig
	if path != "" && config(path, &disk) == nil {
		configured := machineConfig(disk.RemoteAccess)
		v.Configuration = "access_disabled"
		if configured.Enabled {
			v.Configuration = "access_config_enabled"
		}
		v.Restart = "access_config_same"
		if active != configured {
			v.Restart = "access_config_restart"
		}
	}
	return v
}

func (p *panel) dailySettings(ctx context.Context) *dailySettings {
	if p.backup == nil {
		return nil
	}
	v := &dailySettings{Machine: p.machineStatus(), Build: controllerBuild(), EditPanel: configEditCommand(p.backup.panelPath)}
	g, applying, uncertain := p.backup.generationState()
	v.Version = runningPanelVersion()
	if !applying && !uncertain {
		v.ManagementListen = g.config.Listen
	}
	v.Policies = len(g.probeHealthPolicies)
	report := g.alertReport(applying, uncertain)
	switch {
	case ctx.Err() != nil || applying || uncertain:
		v.Alerts = "read_unavailable"
	case report.Invalid:
		v.Alerts = "daily_alerts_invalid"
	case report.Enabled:
		v.Alerts = "daily_alerts_enabled"
	default:
		v.Alerts = "daily_alerts_off"
	}
	for _, c := range report.Channels {
		if !c.Paused {
			v.Channels++
		}
	}
	v.Routes = len(report.Routing.Routes)
	return v
}

var panelDailyMessages = map[string][2]string{
	"access_live_disabled":                  {"Disabled in the running Controller", "در کنترلر در حال اجرا غیرفعال است"},
	"access_op_agent_update":                {"Start Agent update", "شروع به‌روزرسانی Agent"},
	"access_op_agent_update_status":         {"View Agent update status", "مشاهدهٔ وضعیت به‌روزرسانی Agent"},
	"access_op_alert_deliveries":            {"View notification deliveries", "مشاهدهٔ سوابق ارسال اعلان"},
	"access_op_authority":                   {"View resource ownership", "مشاهدهٔ مالکیت منبع"},
	"access_op_cancel_measurement":          {"Cancel measurement", "لغو اندازه‌گیری"},
	"access_op_capabilities":                {"View node capabilities", "مشاهدهٔ قابلیت‌های نود"},
	"access_op_creation_batch_confirm":      {"Confirm path batch", "تأیید گروهی مسیرها"},
	"access_op_creation_batch_preview":      {"Review path batch", "بررسی گروهی مسیرها"},
	"access_op_creation_confirm":            {"Confirm creation", "تأیید ساخت"},
	"access_op_creation_correction_preview": {"Review creation corrections", "بررسی اصلاحات ساخت"},
	"access_op_creation_preview":            {"Review creation steps", "بررسی مراحل ساخت"},
	"access_op_creation_status":             {"View creation status", "مشاهدهٔ وضعیت ساخت"},
	"access_op_diagnosis":                   {"View diagnosis", "مشاهدهٔ عیب‌یابی"},
	"access_op_frp_registration":            {"View FRP registration", "مشاهدهٔ ثبت FRP"},
	"access_op_inspect":                     {"Request resource inspection", "درخواست بازرسی منبع"},
	"access_op_instance_lifecycle_preview":  {"Review instance action", "بررسی اقدام روی نمونه"},
	"access_op_node_metadata_save":          {"Edit node labels and groups", "ویرایش برچسب‌ها و گروه‌های نود"},
	"access_op_overview":                    {"View Controller overview", "مشاهدهٔ نمای کلی کنترلر"},
	"access_op_path_cancel":                 {"Cancel path test", "لغو آزمون مسیر"},
	"access_op_path_preview":                {"Review path test", "بررسی آزمون مسیر"},
	"access_op_path_rank":                   {"Compare path tests", "مقایسهٔ آزمون‌های مسیر"},
	"access_op_path_submit":                 {"Start path test", "شروع آزمون مسیر"},
	"access_op_path_submit_prepared":        {"Start reviewed path test", "شروع آزمون بررسی‌شدهٔ مسیر"},
	"access_op_probe":                       {"View check result", "مشاهدهٔ نتیجهٔ بررسی"},
	"access_op_probe_definition":            {"View check definition", "مشاهدهٔ تعریف بررسی"},
	"access_op_probe_definitions":           {"Browse check definitions", "مشاهدهٔ فهرست تعریف‌های بررسی"},
	"access_op_probe_health":                {"View check health", "مشاهدهٔ سلامت بررسی"},
	"access_op_probe_health_set":            {"View health of selected checks", "مشاهدهٔ سلامت بررسی‌های انتخابی"},
	"access_op_probes":                      {"Browse check results", "مشاهدهٔ فهرست نتایج بررسی"},
	"access_op_recovery_backup":             {"View backup details", "مشاهدهٔ جزئیات نسخهٔ پشتیبان"},
	"access_op_recovery_catalog":            {"Browse backup catalog", "مشاهدهٔ فهرست نسخه‌های پشتیبان"},
	"access_op_recovery_catalogs":           {"List backup catalogs", "مشاهدهٔ فهرست مخزن‌های پشتیبان"},
	"access_op_register":                    {"Register node", "ثبت نود"},
	"access_op_revoke_node":                 {"Revoke node enrollment", "لغو عضویت نود"},
	"access_op_route_plan":                  {"View route change plan", "مشاهدهٔ برنامهٔ تغییر مسیر"},
	"access_op_route_plan_cancel":           {"Cancel route change", "لغو تغییر مسیر"},
	"access_op_route_plan_prepare":          {"Prepare route change", "آماده‌سازی تغییر مسیر"},
	"access_op_route_plan_submit":           {"Submit route change", "ارسال تغییر مسیر"},
	"access_op_storage":                     {"View database storage", "مشاهدهٔ فضای ذخیره‌سازی پایگاه داده"},
	"access_op_tunnel_quality":              {"View tunnel quality", "مشاهدهٔ کیفیت تونل"},

	"access_api_endpoint": {"API endpoint", "نشانی API"},
	"access_mcp_endpoint": {"MCP endpoint", "نشانی MCP"},
	"access_lookup":       {"Find nodes and resources", "جست‌وجوی نود و منبع"},
	"access_refine":       {"More results available. Narrow the search or type an exact identifier.", "نتایج بیشتری وجود دارد. جست‌وجو را دقیق‌تر کنید یا شناسهٔ کامل را وارد کنید."},
	"access_no_choices":   {"No matching nodes or resources.", "نود یا منبع منطبقی پیدا نشد."},
	"access_test":         {"Test draft permissions", "آزمون مجوزهای پیش‌نویس"},
	"access_test_help":    {"Check one scope against the rows above. Use a specific operation and action, leaving action blank when unused. This does not authenticate a client, check expiry, issue a key or run the operation. Some operations need several scopes.", "یک دامنه را با ردیف‌های بالا بسنجید. عملیات و اقدام مشخصی را وارد کنید و اگر اقدامی لازم نیست آن را خالی بگذارید. این آزمون کلاینت را احراز هویت نمی‌کند، انقضا را نمی‌سنجد، کلید نمی‌سازد و عملیات را اجرا نمی‌کند. برخی عملیات به چند دامنه نیاز دارند."},
	"access_test_match":   {"At last test, a permission matched this scope.", "در آخرین آزمون یک مجوز با این دامنه منطبق بود."},
	"access_test_miss":    {"At last test, no permission matched this scope.", "در آخرین آزمون مجوزی با این دامنه منطبق نبود."},
	"access_test_revoke":  {"Revocation disables access. Select edit or rotation to test a draft.", "لغو کلید دسترسی را غیرفعال می‌کند. برای آزمون پیش‌نویس، ویرایش یا تعویض را انتخاب کنید."},
	"access_test_invalid": {"Review the permission rows and enter an operation, node and resource to test. Use * only for a whole node or resource scope in this test.", "ردیف‌های مجوز را بررسی کنید و عملیات، نود و منبع مورد آزمون را وارد کنید. در این آزمون فقط برای همهٔ نودها یا منابع از * استفاده کنید."},

	"access_config_file":      {"HTTPS in the configuration file", "HTTPS در فایل پیکربندی"},
	"access_config_enabled":   {"Enabled", "فعال"},
	"access_config_unknown":   {"Could not compare the selected file with the running configuration.", "مقایسهٔ فایل انتخاب‌شده با تنظیمات در حال اجرا ممکن نشد."},
	"access_config_same":      {"HTTPS settings match. Restart after replacing certificate or key files.", "تنظیمات HTTPS یکسان است. پس از تعویض فایل گواهی یا کلید، سرویس را دوباره راه‌اندازی کنید."},
	"access_config_restart":   {"Restart pending. Review the changed HTTPS settings before restarting the Controller.", "راه‌اندازی مجدد لازم است. پیش از راه‌اندازی مجدد کنترلر، تغییرات تنظیمات HTTPS را بررسی کنید."},
	"access_live":             {"Current listener", "شنوندهٔ فعلی"},
	"access_unit":             {"Controller unit", "واحد کنترلر"},
	"access_unit_unknown":     {"Unit not identified", "واحد شناسایی نشد"},
	"access_observed":         {"Last successful authenticated call since startup", "آخرین فراخوانی موفق با احراز هویت از زمان راه‌اندازی"},
	"access_unobserved":       {"No verified call observed", "هنوز فراخوانی تأییدشده‌ای ثبت نشده است"},
	"access_observation_help": {"Past calls do not prove current access or how a client checks the certificate.", "فراخوانی قبلی دسترسی فعلی یا نحوهٔ بررسی گواهی توسط کلاینت را اثبات نمی‌کند."},
	"access_endpoint_help":    {"Replace HOST or the bind address with the name on the trusted certificate when connecting remotely.", "برای اتصال از راه دور، به‌جای HOST یا نشانی محلی از نام درج‌شده در گواهی معتبر استفاده کنید."},
	"access_rotated":          {"Key rotated. Use the new bearer for new requests. The old key no longer works.", "کلید تعویض شد. برای درخواست‌های جدید از توکن تازه استفاده کنید. کلید قبلی دیگر معتبر نیست."},
	"access_revoked":          {"Key revoked. New requests are blocked. Previously accepted work may continue.", "کلید لغو شد. درخواست‌های جدید پذیرفته نمی‌شوند. کارهای پذیرفته‌شدهٔ قبلی ممکن است ادامه یابند."},

	"daily_listener_bound":   {"Listening", "در حال شنیدن"},
	"daily_listener_unknown": {"Listener not yet observed", "وضعیت سرویس هنوز مشخص نیست"},
	"daily_listener_failed":  {"Listener unavailable", "سرویس در دسترس نیست"},
	"daily_alerts_off":       {"Notifications off", "ارسال اعلان خاموش است"},
	"daily_alerts_enabled":   {"Notifications enabled", "ارسال اعلان فعال است"},
	"daily_alerts_invalid":   {"Review notification settings", "تنظیمات اعلان را بررسی کنید"},
	"daily_routes":           {"Routes", "مسیرهای ارسال"},
	"daily_channels":         {"Unpaused channels", "کانال‌های متوقف‌نشده"},
	"daily_policies":         {"Health policies", "سیاست‌های سلامت"},
	"daily_alerts_next":      {"Review rules and test delivery", "بررسی قوانین و آزمون ارسال"},
	"daily_updates_next":     {"Check builds and plan an update", "بررسی نسخه‌ها و آماده‌سازی به‌روزرسانی"},
	"daily_access_next":      {"Set up HTTPS and client grants", "تنظیم HTTPS و مجوزهای کلاینت"},
	"daily_connect":          {"Connect a client", "اتصال کلاینت"},
	"daily_api_help":         {"Use the HTTPS name trusted by the client and the API port. Send the bearer in the Authorization header. Check catalog access first, then try a granted read. The panel login and Agent address are separate.", "از نام معتبر HTTPS و پورت API استفاده کنید. توکن را در سرآیند Authorization بفرستید. ابتدا دسترسی به فهرست و سپس یک خواندن مجاز را بیازمایید. ورود به پنل و نشانی Agent جدا هستند."},
	"daily_tls":              {"Configure HTTPS on the Controller", "تنظیم HTTPS روی کنترلر"},
	"daily_config":           {"Keep a protected copy and an SSH session open. Edit the selected file locally. Preserve its owner and private permissions. Confirm the service before restarting. If no restart command is shown, use the service manager for this installation. If access fails, restore the copy and restart again.", "نسخهٔ پشتیبان خصوصی و نشست SSH را حفظ کنید. فایل را روی سرور با حفظ مالک و مجوزهای خصوصی ویرایش کنید. پیش از راه‌اندازی مجدد نام سرویس را بررسی کنید. اگر دستوری نمایش داده نمی‌شود از مدیر سرویس همین نصب استفاده کنید. اگر اتصال برقرار نشد، نسخهٔ قبلی را برگردانید و سرویس را دوباره راه‌اندازی کنید."},
	"daily_tls_help":         {"Merge this example into the Controller JSON. Choose an address reachable from the intended client and a matching certificate and key readable by the service. Loopback serves local clients only.", "این نمونه را در JSON کنترلر ادغام کنید. نشانی در دسترس کلاینت و گواهی و کلید متناظر با دسترسی خواندن سرویس را انتخاب کنید. نشانی محلی فقط به کلاینت‌های همان سرور سرویس می‌دهد."},
	"daily_panel_help":       {"For an existing certificate, set public_url, listen, cert and key in the panel file. Keep one TLS mode. Verify the new HTTPS URL from a second session.", "برای گواهی موجود، public_url و listen و cert و key را در فایل پنل تنظیم کنید. فقط یک روش TLS را نگه دارید. نشانی جدید HTTPS را در نشست دوم بررسی کنید."},
}
