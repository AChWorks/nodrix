package main

import (
	"path/filepath"
	"strings"

	"github.com/AChWorks/nodrix/internal/deployment"

	native "github.com/AChWorks/nodrix/packaging/systemd"
)

// The TUI uses the same local identity and management selection consumers,
// not a parallel installer, registration manager or JSON writer.
func (c *operatorConsole) preparedAgentRecovery() error {
	c.heading("Recover existing Agent", "بازیابی Agent موجود")
	c.line("1. Export retained public request", "1. دریافت درخواست عمومی ثبت‌شده")
	c.line("2. Finalize retained public response", "2. نهایی‌سازی پاسخ عمومی ثبت‌شده")
	c.line("3. Inspect or edit management routes", "3. مشاهده یا ویرایش مسیرهای مدیریت")
	c.line("4. Connect an existing local-only Agent", "4. اتصال Agent محلی موجود به کنترلر")
	c.line("0. Back", "0. بازگشت")
	choice, err := c.required("Select", "انتخاب", "")
	if err != nil {
		return err
	}
	n, err := consoleNumber(choice)
	if err != nil || n < 0 || n > 4 {
		return consoleInstallError("select an available recovery action")
	}
	switch n {
	case 0:
		return errConsoleBack
	case 1, 2:
		dir, err := c.absPath("Existing Node identity directory", "پوشه هویت موجود نود", native.DefaultAgentIdentityDirectory)
		if err != nil {
			return err
		}
		if n == 1 {
			return runEnrollmentCommand(c.ctx, []string{"request", "-directory", dir}, c.out, c.out)
		}
		response, err := c.absPath("Downloaded public response.json", "مسیر فایل response.json دریافت‌شده", "")
		if err != nil {
			return err
		}
		c.line("This finalizes only the existing identity; no installation or service restart.", "فقط هویت موجود نهایی می‌شود؛ نصب یا راه‌اندازی مجدد سرویس انجام نمی‌شود.")
		return runEnrollmentCommand(c.ctx, []string{"finish", "-directory", dir, "-response", response}, c.out, c.out)
	case 3:
		return c.managementPathsSelection()
	case 4:
		return c.localAgentManagementSelection()
	}
	return nil
}

func (c *operatorConsole) managementPathsSelection() error {
	path, err := c.absPath("Existing Agent configuration", "پیکربندی Agent موجود", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig))
	if err != nil {
		return err
	}
	var selected agentConfig
	if err = config(path, &selected); err != nil {
		return err
	}
	result, err := readLocalManagementPaths(path, selected)
	if err != nil {
		c.result(nil, err)
		c.line("You can select corrected routes or restore the base configuration.", "می‌توانید مسیرهای صحیح را انتخاب یا مسیرهای پیکربندی اصلی را بازیابی کنید.")
	} else if err = c.show(result); err != nil {
		return err
	}
	mode, err := c.choice("Management routes", "مسیرهای مدیریت", []string{"keep", "edit", "inherit", "activate"}, "keep")
	if err != nil || mode == "keep" {
		return err
	}
	if mode == "activate" {
		unit, err := c.absPath("Existing Agent service fragment", "فایل سرویس Agent موجود", "/etc/systemd/system/nodrix-agent.service")
		if err != nil {
			return err
		}
		store, err := c.absPath("Existing application store", "مسیر نصب موجود", deployment.OrdinaryStore)
		if err != nil {
			return err
		}
		operation, err := c.ask("Operation ID for reconciliation (Enter for new)", "شناسه عملیات برای ادامه (Enter برای عملیات جدید)", "")
		if err != nil {
			return err
		}
		if err = c.confirm("Start or restart only this selected Agent to load the saved routes?", "فقط همین سرویس Agent برای بارگذاری مسیرهای ذخیره‌شده اجرا یا راه‌اندازی مجدد شود؟"); err != nil {
			return err
		}
		args := []string{"activate", "-config", path, "-unit-path", unit, "-store", store}
		if operation != "" {
			args = append(args, "-operation", operation)
		}
		return runLocalManagementPaths(c.ctx, args, c.out, c.out)
	}
	args := []string{mode, "-config", path}
	if mode == "edit" {
		primary := result.Primary
		if primary == "" {
			primary = "direct"
		}
		primary, err = c.required("Primary TCP host:port or direct", "مسیر اصلی host:port یا direct", primary)
		if err != nil {
			return err
		}
		if primary == "direct" {
			primary = ""
		}
		alternates := strings.Join(result.Alternates, ", ")
		if alternates == "" {
			alternates = "none"
		}
		alternates, err = c.required("Ordered alternate host:port values separated by commas, or none", "مسیرهای جایگزین host:port به ترتیب با ویرگول، یا none", alternates)
		if err != nil {
			return err
		}
		args = []string{"set", "-config", path, "-primary", primary}
		if alternates != "none" {
			for _, value := range strings.Split(alternates, ",") {
				args = append(args, "-alternate", strings.TrimSpace(value))
			}
		}
	}
	if err := c.confirm("Save the selected management routes for the next Agent start?", "مسیرهای مدیریت انتخاب‌شده برای شروع بعدی Agent ذخیره شوند؟"); err != nil {
		return err
	}
	if err := runLocalManagementPaths(c.ctx, args, c.out, c.out); err != nil {
		return err
	}
	c.line("Saved, not yet active. Select activate or restart only the selected Agent normally. Verify authenticated Controller contact; no reinstall is needed.", "ذخیره شد، هنوز فعال نیست. گزینه activate را انتخاب کنید یا فقط Agent انتخاب‌شده را به روش عادی راه‌اندازی مجدد کنید. تماس احراز هویت‌شده را در کنترلر بررسی کنید؛ نصب مجدد لازم نیست.")
	return nil
}

func (c *operatorConsole) localAgentManagementSelection() error {
	c.heading("Connect local-only Agent", "اتصال Agent محلی")
	c.line("Keep the existing Node, epoch, journal, native configuration and service. Do not reinstall.", "نود، Epoch، Journal، تنظیمات بومی و سرویس موجود حفظ می‌شوند؛ نصب مجدد لازم نیست.")
	action, err := c.choice("Step", "مرحله", []string{"prepare", "request", "finish", "apply"}, "prepare")
	if err != nil {
		return err
	}
	path, err := c.absPath("Existing Agent configuration", "پیکربندی Agent موجود", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig))
	if err != nil {
		return err
	}
	dir, err := c.absPath("Management identity directory", "پوشه هویت مدیریت", path+".managed-identity")
	if err != nil {
		return err
	}
	switch action {
	case "request":
		return runEnrollmentCommand(c.ctx, []string{"request", "-directory", dir}, c.out, c.out)
	case "finish":
		cert, err := c.absPath("Issued public client certificate", "گواهی عمومی Client صادرشده", "")
		if err != nil {
			return err
		}
		expiry, err := c.registrationExpirySelection()
		if err != nil {
			return err
		}
		c.line("Copy the registration document to Controller / Add node / Connect existing Agent. This does not register or start the Agent.", "سند عضویت را در Controller / Add node / Connect existing Agent وارد کنید. این مرحله Agent را ثبت یا اجرا نمی‌کند.")
		return runEnrollmentCommand(c.ctx, []string{"finish", "-directory", dir, "-certificate", cert, "-expires-at", expiry}, c.out, c.out)
	case "apply":
		c.line("First admit the registration on the intended Controller and stop only the selected Agent service. Keep other native services running.", "ابتدا عضویت را در کنترلر موردنظر ثبت و فقط سرویس Agent انتخاب‌شده را متوقف کنید. سایر سرویس‌های بومی دست‌نخورده می‌مانند.")
		if err := c.confirm("Save the prepared management settings to the existing stopped Agent configuration?", "تنظیمات آماده مدیریت در پیکربندی Agent متوقف‌شده ذخیره شوند؟"); err != nil {
			return err
		}
		if err := runEnrollmentCommand(c.ctx, []string{"manage-apply", "-config", path, "-directory", dir}, c.out, c.out); err != nil {
			return err
		}
		c.line("Saved for next start, not connected. Use management routes / activate or start only the selected Agent normally. Verify authenticated contact on the Controller.", "برای اجرای بعدی ذخیره شد؛ اتصال هنوز تأیید نشده است. از گزینه مدیریت مسیرها / activate استفاده کنید یا فقط Agent انتخاب‌شده را اجرا کنید. تماس احراز هویت‌شده را در کنترلر بررسی کنید.")
		return nil
	case "prepare":
		var local agentConfig
		if err := config(path, &local); err != nil {
			return err
		}
		if local.ControllerURL != "" || local.TLS.Key != "" || local.TLS.Cert != "" || local.JoinFile != "" {
			return consoleInstallError("existing management identity selected; use existing registration or recovery")
		}
		c.line("The existing Node and epoch must match the intended Controller.", "نود و Epoch موجود باید با کنترلر موردنظر مطابقت داشته باشند.")
		if err := c.show(map[string]string{"node": local.Node, "epoch": local.Epoch}); err != nil {
			return err
		}
		epoch, err := c.required("Actual Controller epoch", "Epoch واقعی کنترلر", local.Epoch)
		if err != nil {
			return err
		}
		endpoint, err := c.required("Controller machine HTTPS URL", "نشانی HTTPS مدیریت کنترلر", "")
		if err != nil {
			return err
		}
		server, err := c.absPath("Trusted public server CA", "مسیر CA عمومی معتبر سرور", "")
		if err != nil {
			return err
		}
		client, err := c.absPath("Trusted public client CA", "مسیر CA عمومی معتبر Client", "")
		if err != nil {
			return err
		}
		name, err := c.ask("TLS name override (optional)", "نام TLS جایگزین (اختیاری)", "")
		if err != nil {
			return err
		}
		primary, err := c.required("Primary TCP host:port or direct", "مسیر اصلی host:port یا direct", "direct")
		if err != nil {
			return err
		}
		if primary == "direct" {
			primary = ""
		}
		alternates, err := c.required("Ordered alternate host:port values separated by commas, or none", "مسیرهای جایگزین host:port به ترتیب با ویرگول، یا none", "none")
		if err != nil {
			return err
		}
		args := []string{"manage-prepare", "-config", path, "-directory", dir, "-epoch", epoch, "-controller-url", endpoint, "-server-ca", server, "-client-ca", client, "-server-name", name, "-primary", primary}
		if alternates != "none" {
			for _, v := range strings.Split(alternates, ",") {
				args = append(args, "-alternate", strings.TrimSpace(v))
			}
		}
		if err := c.confirm("Prepare the public request and private management identity without stopping or changing the current Agent?", "درخواست عمومی و هویت خصوصی مدیریت بدون توقف یا تغییر Agent فعلی آماده شوند؟"); err != nil {
			return err
		}
		if err := runEnrollmentCommand(c.ctx, args, c.out, c.out); err != nil {
			return err
		}
		c.line("Obtain the issued client certificate from the independently trusted issuer, then use finish. You can retrieve the same public request with request.", "گواهی Client را از صادرکننده معتبر دریافت کنید و سپس finish را انتخاب کنید. درخواست عمومی ثبت‌شده از گزینه request قابل دریافت است.")
		return nil
	}
	return nil
}
