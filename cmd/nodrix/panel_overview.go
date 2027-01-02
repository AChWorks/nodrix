package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
)

type overviewSlice struct {
	Key            string
	Count          int
	Stroke, Offset string
}
type overviewTotals struct {
	Ready, NotReady, Healthy, Failed, Degraded, Total int
	States, Engines                                   []overviewSlice
	FirstFailure                                      *controller.OverviewConnectionTile
}

// Use the same per-path evidence as the table, never a lifecycle receipt.
// Each connection contributes once to the ring and once per involved engine.
func overviewDelivery(rows []controller.OverviewConnectionTile) overviewTotals {
	out := overviewTotals{Total: len(rows)}
	counts, engines := map[string]int{}, map[string]int{}
	for idx := range rows {
		row := &rows[idx]
		if row.LocalReady() {
			out.Ready++
		}
		category := row.DeliveryCategory()
		if category == "failed" && out.FirstFailure == nil {
			out.FirstFailure = row
		}
		counts[category]++
		names := strings.Split(row.Engine, " + ")
		for i, engine := range names {
			if engine != "" && !slices.Contains(names[:i], engine) {
				engines[engine]++
			}
		}
	}
	out.NotReady = out.Total - out.Ready
	out.Healthy, out.Failed, out.Degraded = counts["healthy"], counts["failed"], counts["degraded"]
	var pos float64
	for _, key := range []string{"healthy", "degraded", "failed", "stale", "unknown"} {
		bucket := overviewSlice{Key: key, Count: counts[key]}
		if bucket.Count != 0 {
			size := 100 * float64(bucket.Count) / float64(out.Total)
			gap := min(.8, .3*size)
			if bucket.Count == out.Total {
				gap = 0
			}
			bucket.Stroke = fmt.Sprintf("%.6f 100", size-gap)
			bucket.Offset = fmt.Sprintf("%.6f", -pos-gap/2)
			pos += size
		}
		out.States = append(out.States, bucket)
	}
	for _, key := range []string{"backhaul", "frp", "stl"} {
		out.Engines = append(out.Engines, overviewSlice{Key: key, Count: engines[key]})
	}
	return out
}

var overviewMessages = map[string][2]string{
	"home_contact":        {"Node contact", "ارتباط مدیریتی نودها"},
	"home_ready":          {"Tunnels ready", "تونل‌های آماده"},
	"home_success":        {"Healthy delivery", "تحویل موفق سرویس"},
	"home_unconfirmed":    {"unconfirmed", "تأییدنشده"},
	"home_old":            {"stale", "گزارش قدیمی"},
	"home_failure":        {"failed", "خطا"},
	"home_unstable":       {"degraded", "ناپایدار"},
	"home_review":         {"to check", "نیازمند بررسی"},
	"home_missing":        {"unknown", "نامشخص"},
	"home_health":         {"Tunnel delivery", "تحویل سرویس از تونل‌ها"},
	"home_title":          {"Delivery states", "وضعیت تحویل"},
	"home_help":           {"Application checks determine delivery. Select a state to filter tunnels.", "مبنای وضعیت، بررسی سرویس است. برای فیلتر تونل‌ها یک وضعیت را انتخاب کنید."},
	"home_healthy":        {"Healthy", "سالم"},
	"home_degraded":       {"Degraded", "ناپایدار"},
	"home_failed":         {"Failed", "ناموفق"},
	"home_stale":          {"Stale", "دادهٔ قدیمی"},
	"home_unknown":        {"Unknown", "نامشخص"},
	"home_def_healthy":    {"Every recent check received the expected response.", "در همهٔ بررسی‌های اخیر پاسخ مورد انتظار دریافت شد."},
	"home_def_degraded":   {"A recent attempt failed. The latest checks passed.", "برخی از بررسی‌های اخیر ناموفق بودند. آخرین پاسخ موفق است."},
	"home_def_failed":     {"A current check found a service response problem.", "در آخرین بررسی سرویس، خطای پاسخ ثبت شد."},
	"home_def_stale":      {"A result is too old to confirm current delivery.", "زمان اعتبار آخرین نتیجه گذشته است. وضعیت فعلی روشن نیست."},
	"home_def_unknown":    {"Delivery is unmeasured or the available checks are inconclusive.", "داده‌ای از بررسی سرویس در دست نیست یا نتیجه قطعی نیست."},
	"home_all_jobs":       {"View all", "همهٔ عملیات"},
	"home_open_all":       {"Show all tunnels", "نمایش همهٔ تونل‌ها"},
	"home_all_alerts":     {"All findings", "همهٔ هشدارها"},
	"home_failure_on":     {"Delivery failed on", "تحویل سرویس ناموفق در مسیر"},
	"home_local":          {"Engines ready", "موتورها آماده‌اند"},
	"home_notready":       {"Engine readiness unconfirmed", "آمادگی موتورها تأیید نشده است"},
	"home_new_node":       {"Install or connect an Agent", "نصب یا اتصال Agent"},
	"home_tunnel":         {"New tunnel", "تونل جدید"},
	"home_new_tunnel":     {"Choose the route and engine", "انتخاب مسیر و موتور"},
	"home_service":        {"New service", "سرویس جدید"},
	"home_new_service":    {"Set the ingress and destination", "تعیین ورودی و مقصد"},
	"home_test":           {"New path test", "آزمون مسیر جدید"},
	"home_new_test":       {"Measure speed in each direction", "سنجش سرعت هر جهت"},
	"home_customize":      {"Customize overview", "چیدمان نمای کلی"},
	"home_customize_note": {"The main warning and status counts always stay visible. This layout is saved in this browser.", "هشدار اصلی و آمار بالای صفحه همیشه دیده می‌شوند. این چیدمان در همین مرورگر ذخیره می‌شود."},
	"home_charts":         {"Traffic and Check-Host", "ترافیک و Check-Host"},
	"home_board":          {"Nodes, tunnels and services", "نودها، تونل‌ها و سرویس‌ها"},
	"home_recent":         {"Service delivery and operations", "تحویل سرویس و عملیات"},
	"home_up":             {"Move up", "انتقال به بالا"},
	"home_down":           {"Move down", "انتقال به پایین"},
	"home_reset":          {"Reset layout", "بازنشانی چیدمان"},
	"home_done":           {"Done", "تمام"},
	"home_sep":            {", ", "، "},
}
