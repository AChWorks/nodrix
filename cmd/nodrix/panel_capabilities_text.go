package main

var panelCapabilityMessages = map[string][2]string{
	"capabilities":                      {"Engine capabilities", "قابلیت‌های موتور"},
	"capability_notice":                 {"Retained discovery and management contact are separate evidence. Neither establishes live reachability, workload ownership, or readiness for an operation.", "شواهد کشف قابلیت و ارتباط مدیریتی مستقل‌اند؛ هیچ‌کدام به‌تنهایی دسترسی فعلی، مالکیت منابع یا آمادگی اجرا را اثبات نمی‌کند."},
	"capability_windows":                {"Freshness windows", "بازه‌های تازگی شواهد"},
	"source_age":                        {"Source age (duration)", "سن مشاهده (مدت)"},
	"receipt_age":                       {"Receipt age (duration)", "سن دریافت (مدت)"},
	"contact_age":                       {"Contact age (duration)", "سن ارتباط (مدت)"},
	"capability_windows_help":           {"For example 15m or 2h. These settings classify this read only; they do not change the Agent, stored history or operation admission.", "برای مثال 15m یا 2h؛ این بازه‌ها فقط ارزیابی همین مشاهده را تغییر می‌دهند، نه Agent، سوابق یا پذیرش عملیات."},
	"capability_contact":                {"Management contact", "ارتباط مدیریتی"},
	"capability_selection":              {"Retained selection", "انتخاب از شواهد ثبت‌شده"},
	"capability_count":                  {"Retained reports", "گزارش‌های ثبت‌شده"},
	"capability_reason":                 {"Evidence reason", "دلیل وضعیت"},
	"capability_source":                 {"Source freshness", "تازگی مشاهده"},
	"capability_receipt":                {"Receipt freshness", "تازگی دریافت"},
	"capability_age_bounds":             {"Lower / upper age bounds", "کران پایین / بالای سن"},
	"capability_report":                 {"Selected discovery report", "گزارش کشف انتخاب‌شده"},
	"capability_version":                {"Observed artifact version", "نسخه فایل اجرایی مشاهده‌شده"},
	"capability_artifact":               {"Configured artifact path", "مسیر فایل اجرایی تنظیم‌شده"},
	"capability_digest":                 {"Verified artifact SHA-256", "چکیده تأییدشده فایل اجرایی"},
	"capability_checks":                 {"Native checks", "بررسی‌های بومی"},
	"capability_profiles":               {"Implemented profiles", "پروفایل‌های پیاده‌سازی‌شده"},
	"capability_profiles_help":          {"Adapter definitions, not qualified operation modes on this host or peer.", "تعریف Adapter؛ نه حالت‌های تأییدشده عملیاتی روی این میزبان یا همتا."},
	"capability_provider_profiles":      {"Provider-advertised profiles", "پروفایل‌های اعلام‌شده توسط موتور"},
	"capability_provider_help":          {"Native public contract only. These profiles may not be implemented in NODRIX; they do not establish host prerequisites, live peer state or operational readiness.", "فقط قرارداد عمومی موتور؛ ممکن است این پروفایل‌ها در NODRIX پیاده‌سازی نشده باشند. این اطلاعات پیش‌نیازهای میزبان، وضعیت فعلی همتا یا آمادگی عملیاتی را اثبات نمی‌کند."},
	"capability_provider_unknown":       {"No observed STL provider contract in this report. Existing implemented profiles remain separate.", "قرارداد موتور STL در این گزارش مشاهده نشده است. پروفایل‌های پیاده‌سازی‌شده مستقل‌اند."},
	"capability_provider_schemas":       {"Capability / intent / response schemas", "طرح‌واره قابلیت / پیکربندی / پاسخ"},
	"capability_provider_conditional":   {"Conditional operations", "عملیات شرطی"},
	"capability_provider_absent":        {"Expected-absence operations", "عملیات با شرط نبود منبع"},
	"capability_provider_dependent":     {"Expected-dependent operations", "عملیات با شرط وابستگی"},
	"capability_provider_replacement":   {"Expected replacement phase", "شرط مرحله جایگزینی"},
	"capability_provider_throughput":    {"Throughput discovery command", "فرمان کشف قابلیت سنجش گذردهی"},
	"capability_provider_role":          {"Native role semantics", "معنای نقش بومی"},
	"capability_provider_families":      {"Underlay / link address families", "خانواده آدرس زیرساخت / لینک"},
	"capability_provider_create":        {"Create command / schemas", "فرمان ایجاد / طرح‌واره‌ها"},
	"capability_provider_pairing":       {"Pairing format / schemas", "قالب جفت‌سازی / طرح‌واره‌ها"},
	"capability_provider_routed":        {"Routed peer prefixes", "پیشوندهای مسیریابی‌شده همتا"},
	"capability_provider_activation":    {"Local activation", "فعال‌سازی محلی"},
	"capability_provider_mtu":           {"Local MTU edit", "ویرایش محلی MTU"},
	"capability_provider_queue":         {"Local TX queue edit", "ویرایش محلی صف TX"},
	"capability_provider_prerequisites": {"Local prerequisite observation", "مشاهده پیش‌نیاز محلی"},
	"capability_provider_yes":           {"Advertised", "اعلام‌شده"},
	"capability_provider_no":            {"Not advertised", "اعلام نشده"},
	"capability_layer":                  {"Layer / address family", "لایه / خانواده آدرس"},
	"capability_direction":              {"Payload direction", "جهت داده"},
	"capability_security":               {"Security description", "توصیف امنیت"},
	"capability_optional":               {"Optional", "اختیاری"},
	"capability_no_adapters_read":       {"No adapter observations in this report.", "مشاهده‌ای از موتور در این گزارش ثبت نشده است."},
	"capability_no_selection":           {"No uniquely selectable report. Missing, pruned or incomparable evidence is not proof of absent engines.", "گزارش قابل انتخاب یکتا موجود نیست؛ نبودن، حذف طبق نگهداری یا مقایسه‌ناپذیری شواهد، نبود موتور را ثابت نمی‌کند."},
	"capability_provenance":             {"Exact observation reference", "مرجع دقیق مشاهده"},
	"cap_state_recent":                  {"Recent", "تازه"},
	"cap_state_stale":                   {"Stale", "قدیمی"},
	"cap_state_unknown":                 {"Unknown", "نامشخص"},
	"cap_state_unique_retained":         {"Unique among retained reports", "یکتا میان گزارش‌های ثبت‌شده"},
	"cap_state_partial_retained":        {"Partial selection", "انتخاب ناقص"},
	"cap_state_ambiguous_retained":      {"Ambiguous history", "سابقه مبهم"},
	"cap_state_no_retained":             {"No retained report", "گزارشی ثبت نشده"},
	"cap_state_complete":                {"Traversal complete", "پیمایش کامل"},
	"cap_state_partial":                 {"Traversal partial", "پیمایش ناقص"},
	"cap_state_needs_validation":        {"Needs operational validation", "نیازمند اعتبارسنجی عملیاتی"},
	"cap_state_observed":                {"Observed", "مشاهده‌شده"},
	"cap_state_revoked":                 {"Revoked", "لغوشده"},
	"cap_state_not_enrolled":            {"Not enrolled", "عضو نشده"},
	"cap_state_never_seen":              {"Never contacted", "بدون ارتباط ثبت‌شده"},
}

// Missing metadata is not equivalent to an explicit negative advertisement.
func panelProviderFlag(flag *bool) string {
	if flag == nil {
		return "unknown"
	}
	if *flag {
		return "capability_provider_yes"
	}
	return "capability_provider_no"
}
