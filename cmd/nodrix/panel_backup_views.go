package main

import (
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/recovery"
)

type panelRecoveryList struct {
	LatestImport *panelImport
	Partial      bool
	Maximum      uint64
	Delivery     map[string]controller.BackupDeliveryStatus
}

func panelArchiveAvailable(state string) bool {
	return state == controller.BackupArtifactPresent || state == controller.BackupArtifactVerified
}

func panelArchiveName(lang string, e controller.BackupEntry) string {
	if e.Completion != nil && e.Completion.Artifact != nil {
		switch recovery.BackupHistoryScope(e.Completion.Artifact.DatabaseScope) {
		case recovery.FullDatabase:
			return panelText(lang, "bk_full")
		case recovery.WithoutTelemetryHistory:
			return panelText(lang, "bk_compact")
		}
	}
	return panelText(lang, "bk_archive")
}

// Project once before filtering. The verification time belongs to an
// import receipt. A catalog size observation alone cannot verify a ZIP.
func panelCatalogSummary(o controller.BackupCatalogOverview, catalog string, imports []panelImport) panelRecoveryList {
	r := panelRecoveryList{Delivery: make(map[string]controller.BackupDeliveryStatus, len(o.Deliveries))}
	for _, d := range o.Deliveries {
		r.Delivery[d.BackupID] = d
	}
	for _, e := range o.Catalog.Entries {
		if e.ObservedBytes != nil {
			r.Maximum = max(r.Maximum, *e.ObservedBytes)
		}
	}
	for i := range imports {
		m := &imports[i]
		if m.SourceCatalogID == catalog && m.SourceBackupID != "" && (r.LatestImport == nil || m.At.After(r.LatestImport.At)) {
			r.LatestImport = m
		}
	}
	return r
}

var panelRecoveryMessages = map[string][2]string{
	"bk_archive":       {"Archive", "آرشیو"},
	"bk_integrity":     {"Integrity", "یکپارچگی"},
	"bk_delivery":      {"Delivery", "ارسال"},
	"bk_full":          {"Full", "کامل"},
	"bk_compact":       {"Compact", "فشرده"},
	"bk_choose":        {"Select archive", "انتخاب آرشیو"},
	"bk_inspect":       {"Import & verify selection", "ورود و بررسی انتخاب"},
	"bk_select":        {"Select a local backup", "انتخاب پشتیبان محلی"},
	"bk_latest":        {"Latest backup", "آخرین پشتیبان"},
	"bk_verified":      {"Last verified import from this catalog", "آخرین ورود تأییدشده از این مخزن"},
	"bk_storage":       {"Archive storage", "فضای آرشیوها"},
	"bk_compare":       {"Size bars compare observed files against the largest file in this catalog.", "اندازهٔ هر فایل مشاهده‌شده با بزرگ‌ترین فایل این مخزن مقایسه شده است."},
	"bk_local":         {"Local catalog", "مخزن محلی"},
	"bk_name":          {"Name", "نام"},
	"bk_daily":         {"Daily", "روزانه"},
	"bk_weekly":        {"Weekly", "هفتگی"},
	"bk_custom":        {"Custom interval", "فاصلهٔ سفارشی"},
	"bk_frequency":     {"Frequency", "تناوب"},
	"bk_time":          {"Time (UTC)", "زمان (UTC)"},
	"bk_day":           {"Day of week", "روز هفته"},
	"bk_sun":           {"Sunday", "یکشنبه"},
	"bk_mon":           {"Monday", "دوشنبه"},
	"bk_tue":           {"Tuesday", "سه‌شنبه"},
	"bk_wed":           {"Wednesday", "چهارشنبه"},
	"bk_thu":           {"Thursday", "پنج‌شنبه"},
	"bk_fri":           {"Friday", "جمعه"},
	"bk_sat":           {"Saturday", "شنبه"},
	"bk_dest":          {"Destinations", "مقصدها"},
	"bk_review":        {"Review schedule", "بازبینی زمان‌بندی"},
	"bk_existing":      {"Review the scope, schedule and destination before saving. Local backups can run without external delivery.", "پیش از ذخیره، دامنه، زمان و مقصد را بررسی کنید. پشتیبان محلی به ارسال بیرونی نیاز ندارد."},
	"bk_target":        {"Target comparison", "مقایسه با مقصد"},
	"bk_contents":      {"Restore scope", "دامنهٔ بازیابی"},
	"bk_activity":      {"The latest attempt and the last confirmed delivery can differ.", "آخرین تلاش و آخرین ارسال تأییدشده می‌توانند متفاوت باشند."},
	"bk_history":       {"Recovery points", "نقاط بازیابی"},
	"bk_unavailable":   {"Catalog unavailable. Check the mount, ownership and service access, then reload or select another catalog if available. You can still import a ZIP.", "مخزن در دسترس نیست. اتصال فضای ذخیره‌سازی، مالکیت و دسترسی سرویس را بررسی کنید و صفحه را دوباره بار بگیرید یا در صورت امکان مخزن دیگری انتخاب کنید. همچنان می‌توانید فایل ZIP وارد کنید."},
	"bk_no_local":      {"No available archives in this catalog. Upload a ZIP or select a different catalog.", "آرشیوی در این مخزن در دسترس نیست. فایل ZIP بارگذاری کنید یا مخزن دیگری انتخاب کنید."},
	"bk_time_hint":     {"The first run starts at the next UTC slot. Missed slots are skipped.", "اولین اجرا در نوبت بعدی به وقت UTC است. نوبت‌های از دست رفته تکرار نمی‌شوند."},
	"bk_interval_hint": {"A new interval schedule starts immediately unless paused.", "برنامهٔ فاصله‌ای جدید در صورت فعال بودن بلافاصله اجرا می‌شود."},
}
