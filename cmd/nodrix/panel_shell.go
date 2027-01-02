package main

// The side navigation, section directory and search dialog are projections of
// the same permitted routes. The destination handlers still authorize each read.
type shellLink struct{ URL, Title string }
type shellSection struct {
	shellLink
	Group, Icon        string
	Active, Searchable bool
	Children           []shellLink
}

func (v panelPage) ShellSections() []shellSection {
	var sections []shellSection
	active := shellSectionFor(v)
	group := "nx_network"
	link := func(path, key string) shellLink { return shellLink{path, panelText(v.Lang, key)} }
	add := func(icon, path, key string, children ...shellLink) {
		sections = append(sections, shellSection{
			shellLink: link(path, key), Icon: icon, Active: active == icon,
			Group: panelText(v.Lang, group), Children: children,
			Searchable: icon == "nodes" || icon == "connectivity" && (path == "/human/connections" || path == "/connectivity/connections") || icon == "layers" && (path == "/human/services" || path == "/connectivity/services"),
		})
		group = ""
	}
	if v.Human {
		if h := v.HumanView; h != nil {
			if h.CanNodes {
				add("nodes", "/human/nodes", "nx_nodes")
			}
			switch {
			case h.CanConnections:
				add("connectivity", "/human/connections", "nx_tunnels")
			case h.CanConnectionNew:
				add("connectivity", "/human/connections/new", "nx_tunnels")
			case h.CanResources || h.CanEngineDiscovery:
				add("connectivity", "/human/resources", "nx_engines")
			}
			if h.CanServices {
				add("layers", "/human/services", "nx_services")
			} else if h.CanServiceSave {
				add("layers", "/human/services/edit", "nx_services")
			}
			group = "nx_analysis"
			if h.CanMonitoring {
				var links []shellLink
				if h.CanMonitorIncidents {
					links = append(links, link("/human/monitoring?view=incidents", "nx_incidents"))
				}
				if h.CanMonitorServices {
					links = append(links, link("/human/monitoring?view=services", "nx_bindings"))
				}
				if h.CanMonitorConnections {
					links = append(links, link("/human/monitoring?view=connections", "nx_diagnosis"))
				}
				add("monitoring", "/human/monitoring", "nx_monitoring", links...)
				if h.CanMonitorPaths {
					add("gauge", "/human/monitoring?view=paths", "nx_tests")
				}
				if h.CanQuality {
					add("chart", "/human/monitoring?view=quality", "nx_quality")
				}
			}
			group = "nx_system"
			if h.CanJobs {
				add("operations", "/human/jobs", "nx_operations", link("/human/jobs?state=follow_up", "nx_follow"))
			}
		}
		add("settings", "/human/settings", "nx_settings")
		return sections
	}
	if !v.Offline {
		add("overview", "/overview", "nx_overview")
		add("nodes", "/nodes", "nx_nodes", link("/nodes?view=paths", "nx_paths"), link("/node-onboarding", "node_add"), link("/node-onboarding/bundles", "nx_history"))
		add("connectivity", "/connectivity/connections", "nx_tunnels", link("/connectivity", "nx_engines"), link("/monitoring?view=connections", "nx_diagnosis"), link("/connectivity?view=discovery", "nx_discovery"))
		add("layers", "/connectivity/services", "nx_services", link("/monitoring?view=services", "nx_bindings"), link("/connectivity/services?view=endpoints", "nx_endpoints"))
		group = "nx_analysis"
		add("monitoring", "/monitoring", "nx_monitoring", link("/monitoring?view=incidents", "nx_incidents"), link("/monitoring/reachability/definitions", "nx_probes"), link("/monitoring?view=collection", "nx_collection"), link("/monitoring?view=engines", "nx_health"), link("/monitoring?view=traffic", "nx_traffic"))
		add("gauge", "/connectivity/path-qualification", "nx_tests", link("/monitoring?view=observers", "nx_observers"), link("/monitoring?view=targets", "nx_targets"), link("/connectivity/path-qualification?tab=schedules", "nx_test_schedules"))
		add("chart", "/monitoring?view=quality", "nx_quality", link("/monitoring?view=quality&tab=comparison", "nx_compare"), link("/monitoring?view=quality&tab=measurements", "nx_measures"))
		group = "nx_system"
		add("operations", "/operations", "nx_operations", link("/operations/new", "nx_native"), link("/operations?state=follow_up", "nx_follow"))
		add("backup", "/backups", "nx_backups", link("/schedules", "nx_schedules"), link("/restore", "nx_restore"), link("/schedules#destinations", "nx_destinations"))
		add("storage", "/storage", "nx_storage", link("/monitoring/retention", "nx_retention"))
		add("settings", "/settings", "nx_settings", link("/settings/updates", "nx_updates"), link("/settings/alerts", "nx_alerts"), link("/settings/management", "nx_management"), link("/settings/users", "nx_users"), link("/settings/access", "nx_access"))
	} else {
		group = "nx_system"
		add("backup", "/restore", "nx_restore")
		add("storage", "/storage", "nx_storage")
		add("settings", "/settings", "nx_settings")
	}
	return sections
}

func shellSectionFor(v panelPage) string {
	switch v.Page {
	case "overview":
		return "overview"
	case "nodes", "node", "node_management", "register", "node_add", "onboarding_catalog", "onboarding_detail", "onboarding_command", "onboarding_ssh", "onboarding_offline", "human_nodes", "human_node":
		return "nodes"
	case "connectivity", "capabilities", "connections", "connection_new", "connection_detail", "frp_registration", "human_resources", "diagnosis", "native_configuration_draft":
		return "connectivity"
	case "services", "service_edit":
		return "layers"
	case "path_runs", "path_detail", "path_new":
		return "gauge"
	case "monitoring":
		if o := v.Ops; o != nil && o.MonitoringCatalog != nil {
			switch o.MonitoringCatalog.View {
			case "quality":
				return "chart"
			case "paths", "targets", "observers":
				return "gauge"
			case "connections":
				if !v.Human {
					return "connectivity"
				}
			case "services":
				if !v.Human {
					return "layers"
				}
			}
		}
		return "monitoring"
	case "monitoring_collection", "reachability", "probe_detail", "probe_definitions", "probe_definition", "probe_definition_form":
		return "monitoring"
	case "operations", "job", "operation_new", "human_jobs", "human_job":
		return "operations"
	case "backups", "backup", "schedules", "restore", "import", "plan":
		return "backup"
	case "monitoring_retention", "storage":
		return "storage"
	default:
		return "settings"
	}
}

type regionCell struct{ Label, Class, Mark string }
type checkColumn struct {
	Index           int
	Target, Address string
	Iran, Other     regionCell
}

func overviewSignal(lang, signal string) regionCell {
	mark := "—"
	switch signal {
	case "observed":
		mark = "✓"
	case "issue":
		mark = "!"
	case "mixed":
		mark = "◐"
	case "unconfirmed":
		mark = "?"
	case "stale":
		mark = "◷"
	default:
		signal = "unmeasured"
	}
	return regionCell{panelText(lang, "path_result_"+signal), signal, mark}
}

var panelShellMessages = map[string][2]string{
	"ov_chart_help":        {"About these rates", "دربارهٔ نرخ ترافیک"},
	"ov_chart_scope":       {"Current inbound and outbound rates sum node interfaces, excluding loopback. Both ends can report the same traffic. The chart uses receipt minutes in UTC and shows each minute’s reporting node count. Lines stop at missing samples and changes in that count. The same count can include different nodes.", "نرخ فعلی ورودی و خروجی از مجموع رابط‌های نودها به‌جز loopback محاسبه می‌شود. ممکن است هر دو سر ارتباط یک ترافیک را گزارش کنند. زمان نمودار بر پایهٔ دقیقهٔ دریافت به وقت UTC است. خط در نبود نمونه یا تغییر تعداد نودهای گزارش‌دهنده قطع می‌شود. تعداد یکسان به معنی یکسان بودن نودها نیست."},
	"ov_chart_minute":      {"Traffic by minute", "ترافیک در هر دقیقه"},
	"ov_chart_in":          {"Inbound", "ورودی"},
	"ov_chart_out":         {"Outbound", "خروجی"},
	"ov_chart_gap":         {"No data", "بدون داده"},
	"ov_check_help":        {"Observation methods", "روش‌های بررسی"},
	"ov_check_scope":       {"Each column compares Iran and other locations for one target, method and run. Totals include all targets on this tab. A service Ping checks its ingress host only, including for UDP. It does not test a service port.", "هر ستون نتایج ایران و سایر نقاط را برای یک مقصد، روش و نوبت بررسی مقایسه می‌کند. آمار همهٔ مقصدهای این زبانه را در بر می‌گیرد. پینگ سرویس، از جمله برای UDP، فقط دسترسی به میزبان ورودی را می‌سنجد و پورت سرویس را آزمایش نمی‌کند."},
	"ov_check_nodes":       {"Node IPs", "نودها"},
	"ov_check_other":       {"Other", "سایر نقاط"},
	"ov_check_latest":      {"Latest", "آخرین بررسی"},
	"ov_check_every":       {"Every", "هر"},
	"ov_check_switch":      {"Switch region totals", "تغییر منطقهٔ آمار"},
	"ov_check_observed":    {"Reply", "موفق"},
	"ov_check_issue":       {"Issue", "خطا"},
	"ov_check_mixed":       {"Mixed", "متفاوت"},
	"ov_check_unconfirmed": {"Unconfirmed", "تأییدنشده"},
	"ov_check_stale":       {"Stale", "قدیمی"},
	"ov_check_unmeasured":  {"No data", "بی‌داده"},
	"ov_check_no_nodes":    {"No eligible public node IPs.", "برای نودها IP عمومی قابل بررسی وجود ندارد."},
	"ov_check_no_services": {"No eligible public service addresses.", "برای ورودی سرویس‌ها نشانی عمومی قابل بررسی وجود ندارد."},

	"nx_expand_tabs":    {"Show all tabs", "نمایش همهٔ زبانه‌ها"},
	"nx_collapse_tabs":  {"Collapse tabs", "جمع کردن زبانه‌ها"},
	"nx_one_node":       {"node", "نود"},
	"nx_many_nodes":     {"nodes", "نود"},
	"shell_more":        {"Show more", "نمایش بیشتر"},
	"nx_network":        {"Network", "شبکه"},
	"nx_analysis":       {"Monitoring & analysis", "پایش و تحلیل"},
	"nx_system":         {"System", "سیستم"},
	"nx_overview":       {"Overview", "نمای کلی"},
	"nx_nodes":          {"Nodes", "نودها"},
	"nx_ascending":      {"Ascending", "صعودی"},
	"nx_descending":     {"Descending", "نزولی"},
	"nx_tunnels":        {"Tunnels", "تونل‌ها"},
	"nx_services":       {"Services", "سرویس‌ها"},
	"nx_monitoring":     {"Monitoring", "پایش"},
	"nx_tests":          {"Network tests", "آزمون‌های شبکه"},
	"nx_quality":        {"Path quality", "کیفیت مسیرها"},
	"nx_operations":     {"Operations", "عملیات"},
	"nx_backups":        {"Backups", "پشتیبان‌گیری"},
	"nx_storage":        {"Storage", "فضای ذخیره‌سازی"},
	"nx_settings":       {"Settings", "تنظیمات"},
	"nx_paths":          {"Management paths", "مسیرهای مدیریت"},
	"nx_history":        {"Enrollment history", "سوابق عضویت"},
	"nx_engines":        {"Engines", "موتورها"},
	"nx_diagnosis":      {"Diagnostics", "عیب‌یابی"},
	"nx_discovery":      {"Discovery", "شناسایی موتور"},
	"nx_bindings":       {"Bindings", "اتصال به مسیر"},
	"nx_endpoints":      {"Endpoints", "نقاط پایانی"},
	"nx_incidents":      {"Incidents", "رخدادها"},
	"nx_probes":         {"Probe definitions", "تعریف بررسی‌ها"},
	"nx_collection":     {"Collection", "گردآوری داده"},
	"nx_health":         {"Engine health", "سلامت موتور"},
	"nx_traffic":        {"Traffic", "ترافیک"},
	"nx_observers":      {"Check-Host observers", "نقاط سنجش Check-Host"},
	"nx_targets":        {"Public targets", "مقصدهای عمومی"},
	"nx_test_schedules": {"Test schedules", "زمان‌بندی آزمون‌ها"},
	"nx_compare":        {"Route comparison", "مقایسه مسیرها"},
	"nx_measures":       {"Measurements", "اندازه‌گیری‌ها"},
	"nx_native":         {"Native actions", "عملیات بومی"},
	"nx_follow":         {"Pending and failed", "در انتظار و ناموفق"},
	"nx_schedules":      {"Schedules", "زمان‌بندی‌ها"},
	"nx_restore":        {"Restore", "بازیابی"},
	"nx_destinations":   {"Destinations", "مقصدها"},
	"nx_retention":      {"Retention", "نگهداری داده"},
	"nx_updates":        {"Updates", "به‌روزرسانی"},
	"nx_alerts":         {"Alerts", "هشدارها"},
	"nx_management":     {"Management", "مدیریت ارتباط"},
	"nx_users":          {"Users", "کاربران"},
	"nx_access":         {"Access", "دسترسی"},
	"nx_control_panel":  {"Control panel", "پنل مدیریت"},
	"nx_all":            {"All sections", "همهٔ بخش‌ها"},
	"nx_find":           {"Search pages or resources", "جست‌وجوی صفحه یا منبع"},
	"nx_search":         {"Search", "جست‌وجو"},
	"nx_search_help":    {"Page, node, tunnel, service or IP", "صفحه، نود، تونل، سرویس یا IP"},
	"nx_no_pages":       {"No matching pages", "صفحه‌ای پیدا نشد"},
	"nx_close":          {"Close", "بستن"},
	"nx_collapse":       {"Collapse navigation", "جمع کردن فهرست"},
	"nx_expand":         {"Expand navigation", "باز کردن فهرست"},
	"nx_create":         {"Create", "ایجاد"},
	"nx_timezone":       {"Last read", "آخرین دریافت"},
	"nx_tools":          {"Display options", "گزینه‌های نمایش"},
	"nx_ping":           {"Ping from Iran", "پینگ از ایران"},
	"nx_delivery":       {"Service delivery", "تحویل سرویس"},
	"nx_preview":        {"Shown tunnels", "تونل‌های نمایش‌داده‌شده"},
	"nx_check":          {"Check-Host", "Check-Host"},
	"nx_tunnel_new":     {"New tunnel", "ایجاد تونل"},
	"nx_service_new":    {"New service", "ایجاد سرویس"},
	"nx_op_new":         {"New operation", "ایجاد عملیات"},
	"nx_details":        {"Details", "جزئیات"},
	"nx_rows":           {"Rows", "ردیف"},
	"nx_all_nodes":      {"All nodes", "همهٔ نودها"},
	"nx_management_kpi": {"Recent contact", "ارتباط مدیریتی تازه"},
	"nx_running":        {"Tunnels last recorded as running", "تونل‌های فعال در آخرین ثبت"},
	"nx_check_targets":  {"Ping targets", "مقصد پینگ"},
	"nx_current":        {"Recent results", "نتایج تازه"},
	"nx_region":         {"Other regions", "سایر نقاط"},
	"nx_active_issues":  {"Active incidents", "هشدارهای فعال"},
	"nx_issue_count":    {"Routes requiring attention", "مسیرهای نیازمند بررسی"},
	"nx_investigate":    {"Investigate", "بررسی مشکل"},
	"nx_appear":         {"Overview panels", "کارت‌های نمای کلی"},
	"nx_activity":       {"Recent activity", "فعالیت اخیر"},
	"nx_directory":      {"Resource status", "وضعیت منابع"},
	"nx_traffic_down":   {"Inbound", "دریافتی"},
	"nx_ping_unknown":   {"Regional readings are unavailable. Showing the inventory without the regional filter or sort.", "نتایج منطقه‌ای در دسترس نیست. فهرست بدون فیلتر و مرتب‌سازی منطقه‌ای نمایش داده می‌شود."},
	"nx_node_ping":      {"Ping · Iran / other", "پینگ · ایران / سایر نقاط"},
	"nx_traffic_up":     {"Outbound", "ارسالی"},
	"nx_pulse":          {"Check-Host", "Check-Host"},
	"nx_prior":          {"Previous", "قبلی"},
	"nx_next":           {"Next", "بعدی"},
	"nx_hours":          {"1h", "1h"},
	"nx_quarter":        {"15m", "15m"},
	"nx_day":            {"24h", "24h"},
	"nx_opsMore":        {"View all", "مشاهده همه"},
	"nx_updating":       {"Refreshing", "در حال دریافت"},
	"nx_board_more":     {"Full inventory", "فهرست کامل"},
	"nx_overviewlinks":  {"Recent contact and lifecycle details", "جزئیات ارتباط و وضعیت ثبت‌شده"},
	"nx_services_empty": {"View service endpoints and current bindings", "بررسی مقصد سرویس‌ها و مسیرهای متصل"},
	"nx_shown":          {"Preview", "پیش‌نمایش"},
}
