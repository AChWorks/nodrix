package main

func init() {
	panelMessageCatalogs = append(panelMessageCatalogs, map[string][2]string{
		"admin_no_follow":         {"No pending or failed operations", "عملیاتی در انتظار یا ناموفق نیست"},
		"admin_native":            {"Native engines", "موتورهای بومی"},
		"admin_channel":           {"Add channel", "افزودن کانال"},
		"admin_observed_share":    {"Breakdown of measured tables", "سهم جدول‌های اندازه‌گیری‌شده از حجم داده‌ها"},
		"admin_retention_editor":  {"Retention settings", "تنظیمات نگهداری"},
		"admin_controller":        {"Controller", "کنترلر"},
		"admin_addresses":         {"Controller endpoints", "نشانی‌های کنترلر"},
		"admin_management_listen": {"Configured management listener", "نشانی تعیین‌شده برای درگاه مدیریت"},
		"admin_version":           {"Version", "نسخه"},
		"admin_customize":         {"Customize Overview", "چیدمان نمای کلی"},
		"admin_on_page":           {"On this page", "در این صفحه"},
		"admin_workspace":         {"Workspace", "محیط کار"},
		"admin_light":             {"Light", "روشن"},
		"admin_dark":              {"Dark", "تیره"},
		"admin_administration":    {"Administration", "مدیریت"},
		"admin_jobs":              {"Jobs", "گزارش عملیات"},
		"admin_enabled_schedules": {"Enabled schedules", "زمان‌بندی‌های فعال"},
		"admin_import":            {"Import and verify", "ورود و اعتبارسنجی"},
		"admin_usage":             {"Usage", "مصرف"},
		"admin_channels":          {"Channels", "کانال‌ها"},
		"admin_accounts":          {"Accounts", "حساب‌ها"},
		"admin_account_help":      {"Linked API and MCP clients follow the account’s current permissions.", "دسترسی کلاینت‌های متصل API و MCP تابع مجوزهای فعلی حساب است."},
		"admin_effective":         {"Effective access", "دسترسی مؤثر"},
		"admin_scope":             {"Scope", "دامنه"},
		"admin_filter":            {"Filter this list", "جست‌وجو در فهرست"},
		"admin_no_matches":        {"No matching records", "موردی پیدا نشد"},
	})
}
