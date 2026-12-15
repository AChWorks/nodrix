package main

var panelMonitoringMessages = map[string][2]string{
	"monitoring_analyze_rates":                         {"Analyze counter intervals", "تحلیل بازه‌های شمارنده"},
	"monitoring_rates_title":                           {"CPU and traffic intervals", "بازه‌های CPU و ترافیک"},
	"monitoring_rates_notice":                          {"Historical local estimates, not current utilization, throughput capacity, or receiver goodput. Rates use adjacent native acquisition windows and qualified counter identity. Both endpoints must be inside the selected receipt window.", "تخمین‌های محلی تاریخی، نه مصرف لحظه‌ای، ظرفیت عبور یا نرخ دریافت مقصد. نرخ‌ها با بازه‌های متوالی برداشت بومی و هویت معتبر شمارنده محاسبه می‌شوند. هر دو نمونه باید در بازه دریافت انتخاب‌شده باشند."},
	"monitoring_rate_anchor":                           {"Selected historical domain", "دامنه تاریخی انتخاب‌شده"},
	"monitoring_select_domain":                         {"Use this sample's domain", "انتخاب دامنه این نمونه"},
	"monitoring_rate_page":                             {"The last received sample on this page selects the domain by default. Choose another sample below to inspect its domain. Other domains and unqualified intervals are not combined.", "به‌طور پیش‌فرض آخرین نمونه دریافت‌شده در این صفحه دامنه را تعیین می‌کند. برای بررسی دامنه دیگر نمونه آن را در پایین انتخاب کنید. دامنه‌های متفاوت و بازه‌های فاقد اعتبار با هم ترکیب نمی‌شوند."},
	"monitoring_rate_no_samples":                       {"No retained samples in this receipt window.", "در این بازه دریافت نمونه‌ای ثبت نشده است."},
	"monitoring_rate_anchor_unavailable":               {"Selected sample is no longer on this page. Select a retained sample below or analyze this page again.", "نمونه انتخاب‌شده دیگر در این صفحه نیست. نمونه موجودی را در پایین انتخاب کنید یا این صفحه را دوباره تحلیل کنید."},
	"monitoring_rate_domain_unverified":                {"The selected sample has no verified native clock domain. No rate can be inferred from it.", "نمونه انتخاب‌شده دامنه زمان بومی معتبر ندارد. نمی‌توان از آن نرخ استنتاج کرد."},
	"monitoring_rate_cpu":                              {"CPU execution", "اجرای CPU"},
	"monitoring_rate_ingress":                          {"Ingress", "ورودی"},
	"monitoring_rate_egress":                           {"Egress", "خروجی"},
	"monitoring_rate_window":                           {"Native elapsed bounds", "کران‌های زمان سپری‌شده بومی"},
	"monitoring_rate_clock_regressed":                  {"Native wall clock regressed; elapsed bounds use the native monotonic clock.", "زمان تقویمی بومی عقب رفته است؛ کران‌های مدت از ساعت یکنواخت بومی محاسبه شده‌اند."},
	"monitoring_rate_previous":                         {"Predecessor receipt", "دریافت نمونه قبلی"},
	"monitoring_rate_estimated":                        {"Estimated", "تخمینی"},
	"monitoring_rate_no_value":                         {"No qualified value", "مقدار معتبر موجود نیست"},
	"monitoring_rate_chart_notice":                     {"CPU interval estimates plotted at the destination sample's receipt time. The receipt time is only the chart position, never the rate denominator.", "تخمین بازه‌های CPU در زمان دریافت نمونه مقصد رسم شده‌اند. زمان دریافت فقط موقعیت نقطه است و مخرج محاسبه نرخ نیست."},
	"monitoring_rate_no_lineage":                       {"Native sequence unavailable", "توالی بومی ناموجود"},
	"monitoring_rate_baseline":                         {"Baseline sample; no predecessor", "نمونه پایه؛ بدون نمونه قبلی"},
	"monitoring_rate_not_retained":                     {"Predecessor not retained", "نمونه قبلی ثبت نشده"},
	"monitoring_rate_gap":                              {"Acquisition sequence gap", "گسست توالی نمونه‌برداری"},
	"monitoring_rate_ambiguous":                        {"Ambiguous acquisition sequence", "توالی نمونه‌برداری مبهم"},
	"monitoring_rate_outside_clock_domain":             {"Outside selected clock domain", "خارج از دامنه زمان انتخاب‌شده"},
	"monitoring_rate_outside_receipt_window":           {"Predecessor outside receipt window", "نمونه قبلی خارج از بازه دریافت"},
	"monitoring_rate_interface_scope_unverified":       {"Interface scope unavailable in selected sample", "محدوده اینترفیس در نمونه انتخاب‌شده ناموجود"},
	"monitoring_rate_samples_not_adjacent":             {"Samples not adjacent", "نمونه‌ها متوالی نیستند"},
	"monitoring_rate_counter_windows_unverified":       {"Native acquisition windows unverified", "بازه‌های برداشت بومی نامعتبر"},
	"monitoring_rate_discontinuity":                    {"Counter discontinuity", "گسست شمارنده"},
	"monitoring_rate_unknown":                          {"Unqualified", "فاقد اعتبار"},
	"monitoring_rate_overlapping_intervals":            {"Overlapping acquisition intervals", "بازه‌های نمونه‌برداری هم‌پوشان"},
	"monitoring_rate_intervening_acquisition_evidence": {"Competing acquisition evidence between samples", "شواهد نمونه‌برداری رقیب بین دو نمونه"},
	"monitoring_rate_outside_range_or_boundary":        {"Outside native interval or boundary", "خارج از بازه یا مرز بومی"},
	"monitoring_rate_cpu_reading_unverified":           {"CPU reading unverified", "خوانش CPU تأیید نشده"},
	"monitoring_rate_cpu_set_unverified":               {"CPU set unverified", "مجموعه پردازنده‌ها تأیید نشده"},
	"monitoring_rate_cpu_set_changed":                  {"CPU set changed", "مجموعه پردازنده‌ها تغییر کرده"},
	"monitoring_rate_cpu_counter_decreased":            {"CPU counter decreased", "شمارنده CPU کاهش یافته"},
	"monitoring_rate_guest_accounting_inconsistent":    {"Inconsistent guest CPU accounting", "محاسبه زمان CPU مهمان ناسازگار"},
	"monitoring_rate_cpu_counter_unavailable":          {"CPU counter unavailable", "شمارنده CPU ناموجود"},
	"monitoring_rate_zero_tick_delta":                  {"No elapsed CPU ticks", "بدون افزایش شمارنده زمان CPU"},
	"monitoring_rate_sample_missing":                   {"Sample missing", "نمونه ناموجود"},
	"monitoring_rate_sample_identity_unverified":       {"Sample identity unverified", "هویت نمونه تأیید نشده"},
	"monitoring_rate_counter_identity_changed":         {"Counter identity changed", "هویت شمارنده تغییر کرده"},
	"monitoring_rate_counter_decreased_reset_or_wrap":  {"Counter decreased, reset, or wrapped", "شمارنده کاهش یافته، بازنشانی شده یا سرریز کرده"},
	"monitoring_rate_counters_unavailable":             {"Counters unavailable", "شمارنده‌ها ناموجود"},
	"monitoring_rate_counter_unavailable":              {"Counter unavailable", "شمارنده ناموجود"},
	"monitoring_rate_sibling_counter_decreased":        {"Another counter in the same reading decreased", "شمارنده دیگری در همان خوانش کاهش یافته"},
	"monitoring_rate_interface_reading_unverified":     {"Interface reading unverified", "خوانش اینترفیس تأیید نشده"},
	"monitoring_rate_interface_identity_unverified":    {"Interface identity unverified", "هویت اینترفیس تأیید نشده"},
	"monitoring_rate_interface_index_changed":          {"Interface index changed", "شناسه عددی اینترفیس تغییر کرده"},
	"monitoring_rate_bounds":                           {"Estimated range", "بازه تخمینی"},
}

// Keep unknown diagnostic reason codes visible rather than inventing labels.
func panelMonitoringReason(lang, reason string) string {
	key := "monitoring_rate_" + reason
	if label := panelText(lang, key); label != key {
		return label
	}
	return reason
}
