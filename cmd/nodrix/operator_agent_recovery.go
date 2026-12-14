package main

import (
	"path/filepath"
	"strings"

	native "github.com/AChWorks/nodrix/packaging/systemd"
)

// The TUI uses the same local identity and management selection consumers,
// not a parallel installer, registration manager or JSON writer.
func (c *operatorConsole) preparedAgentRecovery() error {
	c.heading("Recover existing Agent", "بازیابی Agent موجود")
	c.line("1. Export retained public request", "1. دریافت درخواست عمومی ثبت‌شده")
	c.line("2. Finalize retained public response", "2. نهایی‌سازی پاسخ عمومی ثبت‌شده")
	c.line("3. Inspect or edit management routes", "3. مشاهده یا ویرایش مسیرهای مدیریت")
	c.line("0. Back", "0. بازگشت")
	choice, err := c.required("Select", "انتخاب", "")
	if err != nil {
		return err
	}
	n, err := consoleNumber(choice)
	if err != nil || n < 0 || n > 3 {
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
	mode, err := c.choice("Management routes", "مسیرهای مدیریت", []string{"keep", "edit", "inherit"}, "keep")
	if err != nil || mode == "keep" {
		return err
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
	c.line("Saved, not yet active. Restart only the selected Agent normally; inspect actual authenticated contact. No reinstall is needed.", "ذخیره شد، هنوز فعال نیست. فقط Agent انتخاب‌شده را به روش عادی راه‌اندازی مجدد کنید و تماس احراز هویت‌شده را بررسی کنید. نصب مجدد لازم نیست.")
	return nil
}
