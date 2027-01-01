package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type dailySettings struct {
	Machine                    panelMachineStatus
	Build                      *protocol.AgentRuntimeIdentity
	Alerts                     string
	Channels, Routes, Policies int
	EditPanel                  string
}

type panelMachineStatus struct {
	Listen, State, Edit string
	machineListenerObservation
}

// Only show a copyable local edit command for an unambiguous installed path.
// No path, command or credential is accepted back from the browser.
func configEditCommand(path string) string {
	if !filepath.IsAbs(path) || strings.IndexFunc(path, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return ""
	}
	command := "sudoedit -- '" + strings.ReplaceAll(path, "'", "'\\''") + "'"
	// The packaged unit supplies its actual expanded name via systemd %n.
	// Never infer a restart target from a config path or a default instance.
	unit := os.Getenv("NODRIX_CONTROLLER_UNIT")
	if name, ok := strings.CutSuffix(unit, ".service"); ok && setupInstanceName.MatchString(name) {
		command += "\nsudo systemctl restart " + unit + "\nsudo systemctl is-active " + unit
	}
	return command
}

func (p *panel) machineStatus() panelMachineStatus {
	v := panelMachineStatus{State: "access_disabled"}
	m := p.backup
	if m == nil {
		return v
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	v.Edit = configEditCommand(m.path)
	if c := m.current.config.RemoteAccess; c != nil && c.Enabled {
		v.Listen = c.Listen
		v.machineListenerObservation = m.machineListener
		switch {
		case v.Stage != "":
			v.State = "daily_listener_failed"
		case v.Bound != "":
			v.State = "daily_listener_bound"
		default:
			v.State = "daily_listener_unknown"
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
