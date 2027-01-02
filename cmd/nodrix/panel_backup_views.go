package main

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/recovery"
)

type panelRecoveryList struct {
	LatestImport       *panelImport
	Removed            map[string]*panelRemoval
	Missing            int
	HistoryUnavailable bool
	Partial            bool
	Maximum            uint64
	Delivery           map[string]controller.BackupDeliveryStatus
}

type panelRemoval struct {
	Operation string
	At        time.Time
}

// Keep the native file observation separate. Cleanup has its own append-only
// records, including independently published results for interrupted runs.
func (r *panelRecoveryList) observeCleanup(ctx context.Context, path string, entries []controller.BackupEntry) {
	missing := make(map[string]*controller.BackupCompletion)
	for _, e := range entries {
		if e.ArtifactState != controller.BackupArtifactMissing {
			continue
		}
		r.Missing++
		if e.State == controller.BackupCompleted && e.Completion != nil && e.Completion.Artifact != nil && e.RecordFailure == nil {
			missing[e.ID] = e.Completion
		}
	}
	if len(missing) == 0 {
		return
	}
	history, err := controller.ListBackupRetentions(ctx, path)
	if err != nil {
		r.HistoryUnavailable = true
		return
	}
	r.Removed = make(map[string]*panelRemoval)
	for _, op := range history {
		if op.RecordFailure != nil {
			r.HistoryUnavailable = true
			continue
		}
		if op.Intent == nil {
			continue
		}
		// A valid operation's durable items are a prefix of its candidates.
		for i, item := range op.Items {
			c := missing[item.BackupID]
			if c == nil || item.State != controller.RetentionRemoved {
				continue
			}
			selected := op.Intent.Preview.Candidates[i]
			previous := r.Removed[item.BackupID]
			if selected.ID == item.BackupID && selected.CompletedAt.Equal(c.At) && selected.Artifact == *c.Artifact && (previous == nil || item.At.After(previous.At)) {
				r.Removed[item.BackupID] = &panelRemoval{Operation: op.ID, At: item.At}
			}
		}
	}
	r.Missing -= len(r.Removed)
}

// Schedules are configured across catalogs, independently of the
// filtered archive rows and of any successful backup or delivery.
func (v panelPage) EnabledSchedules() int {
	count := 0
	for _, row := range v.Schedules {
		if !row.Paused {
			count++
		}
	}
	return count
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
	"bk_removed":             {"Removed by cleanup", "حذف‌شده در پاک‌سازی"},
	"bk_history_unavailable": {"Cleanup history is incomplete. Check the catalog before attributing missing files to cleanup.", "سابقهٔ پاک‌سازی ناقص است. پیش از نسبت دادن نبود فایل به پاک‌سازی، مخزن را بررسی کنید."},
	"bk_removed_help":        {"Cleanup removed the local ZIP. The catalog and delivery records remain. Verify any independent copy before importing it.", "پاک‌سازی فایل ZIP محلی را حذف کرد. سوابق مخزن و ارسال باقی مانده‌اند. پیش از ورود، نسخهٔ مستقل را بررسی کنید."},

	"bk_preflight":      {"Migration checks before confirmation", "بررسی‌های پیش از تأیید انتقال"},
	"bk_unobserved":     {"The destination was not observed. Verify the selected configuration, database access and service account, then plan again.", "مقصد مشاهده نشد. پیکربندی انتخابی، دسترسی پایگاه داده و حساب سرویس را بررسی و دوباره برنامه‌ریزی کنید."},
	"bk_wrong_writer":   {"Check that this is the intended archive. Keep its epoch and use a fresh management key on the destination.", "درستی آرشیو انتخابی را بررسی کنید. در مقصد دورهٔ دادهٔ آن را حفظ و از کلید مدیریتی تازه استفاده کنید."},
	"bk_occupied":       {"Existing objects or Controller identity detected. Preserve this database and select an empty independent destination.", "اشیا یا هویت کنترلر در مقصد وجود دارد. این پایگاه داده را حفظ کنید و مقصد خالی و مستقلی برگزینید."},
	"bk_running":        {"A Controller for this epoch is running here. Isolate the old writer and use the destination recovery panel before applying.", "کنترلری با این دورهٔ داده در اینجا در حال اجراست. پیش از اجرا، نویسندهٔ قبلی را جدا کنید و از پنل بازیابی مقصد استفاده کنید."},
	"bk_role_help":      {"Confirm role mapping and restore privileges. Reconcile missing roles before applying.", "نگاشت نقش‌ها و مجوزهای بازیابی را بررسی و پیش از اجرا نقش‌های غایب را تعیین تکلیف کنید."},
	"bk_missing_role":   {"Missing destination role", "نقش غایب در مقصد"},
	"bk_change_role":    {"Role attributes differ", "ویژگی‌های نقش متفاوت‌اند"},
	"bk_panel_uid":      {"Panel process UID", "شناسهٔ کاربر فرایند پنل"},
	"bk_service_check":  {"Verify the intended Controller service account, socket owner and file access separately. Use -daemon-uid with the recovery CLI to check the socket.", "حساب سرویس کنترلر مقصد، مالک سوکت و دسترسی فایل‌ها را جداگانه بررسی کنید. برای بررسی سوکت از ‎-daemon-uid در CLI بازیابی استفاده کنید."},
	"bk_snapshot":       {"Database snapshot started", "آغاز برداشت از پایگاه داده"},
	"bk_fate":           {"Only the selected database snapshot is restored. Later changes stay at the source. ZIP files and delivery copies remain separate. Keep Agent journals and private keys on their nodes. The Controller starts separately.", "فقط تصویر انتخابی پایگاه داده بازیابی می‌شود. تغییرات بعدی در مبدأ می‌مانند. فایل‌های ZIP و نسخه‌های ارسالی جدا می‌مانند. دفتر ثبت و کلید خصوصی هر Agent را روی همان نود نگه دارید. کنترلر جداگانه راه‌اندازی می‌شود."},
	"bk_omitted":        {"Raw telemetry observations excluded", "تعداد مشاهدات خام تله‌متری کنارگذاشته‌شده"},
	"bk_prepare":        {"Agent prepared", "آماده‌سازی Agent"},
	"bk_admit":          {"Handover admitted", "پذیرش انتقال"},
	"bk_receipt":        {"Bound artifact accepted", "فایل متصل به نویسنده پذیرفته شد"},
	"bk_payload":        {"Verified payload", "عبور دادهٔ تأییدشده"},
	"bk_test_help":      {"Only positive receiver measurements in the latest Network Test for this node after admission under the selected writer are shown. Verify each required route, direction and application separately.", "فقط دریافت مثبت در آخرین آزمون شبکهٔ این نود پس از پذیرش با نویسندهٔ انتخابی نمایش داده می‌شود. هر مسیر، جهت و برنامهٔ لازم را جداگانه بیازمایید."},
	"bk_prepare_help":   {"Check preparation on the stopped Agent. The destination can confirm the bound artifact only after admission.", "آماده‌سازی را روی Agent متوقف‌شده بررسی کنید. مقصد تنها پس از پذیرش می‌تواند فایل متصل به نویسنده را تأیید کند."},
	"bk_routes":         {"Check saved management routes on the stopped Agent. A saved override may still select the old Controller.", "مسیرهای مدیریتی ذخیره‌شده را روی Agent متوقف‌شده بررسی کنید. ممکن است تنظیم محلی همچنان کنترلر قبلی را انتخاب کند."},
	"bk_test_at_target": {"Review Network Tests on the destination Controller", "آزمون‌های شبکه را روی کنترلر مقصد بررسی کنید"},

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

// Compare only fully observed category subtotals. PostgreSQL also accounts
// for objects outside these categories, so DatabaseBytes is not the scale.
type storageSegment struct {
	Category     string
	Start, Width float64
}

func (v panelPage) StorageSegments() []storageSegment {
	if v.DatabaseStorage == nil {
		return nil
	}
	var total float64
	for _, c := range v.DatabaseStorage.Categories {
		if c.UnobservedRelations != 0 || c.ObservedRelations == 0 || c.ObservedBytes < 0 {
			return nil
		}
		total += float64(c.ObservedBytes)
	}
	if total == 0 {
		return nil
	}
	var segments []storageSegment
	var start float64
	for _, c := range v.DatabaseStorage.Categories {
		width := float64(c.ObservedBytes) / total
		segments = append(segments, storageSegment{c.Category, start, width})
		start += width
	}
	return segments
}
