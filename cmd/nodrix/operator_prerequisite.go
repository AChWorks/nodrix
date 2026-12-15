package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/privatefs"
)

func (c *operatorConsole) controllerTrust() error {
	dir, err := c.absPath("New private trust directory (or exact existing prepared selection)", "پوشه خصوصی Trust جدید (یا انتخاب آماده دقیق موجود)", "")
	if err != nil {
		return err
	}
	names, err := c.required("Controller DNS names / IP addresses separated by spaces", "نام‌های DNS یا IP کنترلر با فاصله", "")
	if err != nil {
		return err
	}
	authority, err := c.required("Authority expiration (RFC3339)", "انقضای CA (RFC3339)", "")
	if err != nil {
		return err
	}
	serving, err := c.required("Serving certificate expiration (RFC3339)", "انقضای گواهی سرویس (RFC3339)", "")
	if err != nil {
		return err
	}
	p := localControllerTrustPlan{Directory: dir, Names: strings.Fields(names), AuthorityNotAfter: authority, ServingNotAfter: serving}
	s, err := controllerTrustSelectionFor(p, time.Now().UTC())
	if err != nil {
		return err
	}
	if err = c.show(s); err != nil {
		return err
	}
	c.line("This prepares separate serving and client issuing identities. No existing or system trust is changed. Keep issuer keys in separately protected custody; do not distribute them to Nodes.", "هویت سرویس و صادرکننده Client جدا آماده می‌شوند. Trust موجود یا سیستم تغییر نمی‌کند. کلیدهای صادرکننده را جداگانه محافظت کنید و به نودها منتقل نکنید.")
	if err = c.confirm("Prepare exactly this private trust selection?", "همین Trust خصوصی آماده شود؟"); err != nil {
		return err
	}
	result, err := prepareControllerTrust(c.ctx, p)
	if err != nil {
		return err
	}
	return c.show(result)
}

func (c *operatorConsole) issueIdentity() error {
	c.line("Use the authorized account that owns the selected Controller configuration and issuer files; for a service-owned installation, use the Controller service account without changing file permissions.", "از حساب کاربری دارای مجوز که مالک پیکربندی کنترلر و فایل‌های صادرکننده انتخابی است استفاده کنید؛ در نصب سرویس، از حساب سرویس کنترلر بدون تغییر مجوز فایل‌ها استفاده کنید.")
	var p localClientIssuePlan
	var err error
	p.Directory, err = c.absPath("New private issuance directory (or original exact selection)", "پوشه خصوصی صدور (یا انتخاب دقیق اصلی)", "")
	if err != nil {
		return err
	}
	p.ControllerConfig, err = c.absPath("Selected Controller configuration", "پیکربندی کنترلر انتخابی", "")
	if err != nil {
		return err
	}
	p.IssuerCertificate, err = c.absPath("Dedicated client issuer public certificate", "گواهی عمومی صادرکننده مستقل Client", "")
	if err != nil {
		return err
	}
	p.IssuerKey, err = c.absPath("Dedicated issuer private key path (not key contents)", "مسیر کلید خصوصی صادرکننده (نه محتوای کلید)", "")
	if err != nil {
		return err
	}
	p.Request, err = c.absPath("Public Node request JSON", "درخواست JSON عمومی نود", "")
	if err != nil {
		return err
	}
	p.RequestSHA256, err = c.digest("Reviewed public request SHA-256", "SHA-256 درخواست عمومی بررسی‌شده")
	if err != nil {
		return err
	}
	p.NotAfter, err = c.required("Client certificate expiration (RFC3339)", "انقضای گواهی Client (RFC3339)", "")
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "request_sha256:", p.RequestSHA256, "not_after:", strconv.Quote(p.NotAfter))
	if err = c.confirm("Issue only the selected Node certificate? No enrollment or activation.", "فقط گواهی نود انتخابی صادر شود؟ ثبت و اجرا انجام نمی‌شود."); err != nil {
		return err
	}
	result, err := issueLocalNodeClient(c.ctx, p)
	if err != nil {
		return err
	}
	return c.show(result)
}

func (c *operatorConsole) nativePackages() error {
	role, err := c.installRole()
	if err != nil {
		return err
	}
	path, err := c.absPath("Selected prepared application configuration", "پیکربندی آماده انتخابی", "")
	if err != nil {
		return err
	}
	_, checks, err := observeNativePackageRequirements(c.ctx, role, path)
	if err != nil {
		return err
	}
	var executable []installationComponent
	for _, check := range checks {
		if check.ExecutableLookup != "" {
			executable = append(executable, check)
		}
	}
	if err = c.show(executable); err != nil {
		return err
	}
	var selected string
	for {
		selected, err = c.required("Exact executable component name from observation", "نام دقیق مؤلفه اجرایی از گزارش", "")
		if err != nil {
			return err
		}
		if _, e := selectedNativePackageRequirement(executable, selected); e == nil {
			break
		}
		c.line("Select a listed executable component.", "یکی از مؤلفه‌های اجرایی فهرست را انتخاب کنید.")
	}
	p := localNativePackagePlan{Role: role, Config: path, Component: selected}
	initial, err := previewNativePackage(c.ctx, p)
	if e := c.show(initial); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	if initial.State != "missing_selected_executable" && initial.State != "alternate_reuse_candidate" {
		return nil
	}
	if initial.Alternative != nil {
		c.line("An alternative executable was found. Review its compatibility and reselect its path if suitable; continue only for the still-missing selected component.", "فایل اجرایی جایگزین پیدا شد. سازگاری آن را بررسی و در صورت مناسب بودن مسیر را انتخاب کنید؛ فقط برای مؤلفه انتخابی ناموجود ادامه دهید.")
	}
	for {
		v, e := c.ask("Exact APT package name[:architecture][=version] (empty: done)", "نام دقیق بسته APT (خالی: پایان)", "")
		if e != nil {
			return e
		}
		if v == "" {
			break
		}
		if !aptExactSpec(v) {
			c.line("Select an exact native package, not a pattern or option.", "بسته دقیق بومی، نه الگو یا Option انتخاب کنید.")
			continue
		}
		p.Packages = append(p.Packages, v)
	}
	for {
		path, e := c.optionalAbsolute("Accepted local .deb path (empty: done)", "مسیر بسته محلی .deb تأییدشده (خالی: پایان)")
		if e != nil {
			return e
		}
		if path == "" {
			break
		}
		sha, e := c.digest("Independently accepted archive SHA-256", "SHA-256 مستقل بسته تأییدشده")
		if e != nil {
			return e
		}
		size, e := c.positive("Accepted archive bytes", "اندازه تأییدشده بسته (بایت)", "", false)
		if e != nil {
			return e
		}
		p.Archives = append(p.Archives, localNativePackageArchive{Path: path, Identity: artifact.Identity{Bytes: size.(int64), SHA256: sha}})
	}
	if len(p.Packages)+len(p.Archives) == 0 {
		return nil
	}
	reviewed, err := previewNativePackage(c.ctx, p)
	if e := c.show(reviewed); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	if reviewed.State != "native_effects_previewed" {
		return nil
	}
	p.ExpectedPreview = reviewed.PreviewSHA256
	dest, err := c.optionalAbsolute("Optional new private directory to retain reviewed package plan", "پوشه خصوصی جدید اختیاری برای برنامه بررسی‌شده بسته‌ها")
	if err != nil {
		return err
	}
	if dest != "" {
		published, e := privatefs.Publish(c.ctx, dest, "console.package_plan", ".nodrix-package-", func(root *os.Root, _ string) error {
			return privatefs.WriteFile(root, "plan.json", 0600, func(w io.Writer) error { return emitRecovery(w, p) })
		})
		if published {
			fmt.Fprintln(c.out, "plan:", strconv.Quote(filepath.Join(dest, "plan.json")))
		}
		if e != nil {
			return e
		}
	}
	c.line("Native APT may change shared dependencies and run package service scripts. Review the native effects and its final transaction prompts. No automatic elevation or retry.", "APT ممکن است وابستگی‌های مشترک را تغییر دهد و اسکریپت سرویس‌ها را اجرا کند. اثرها و پرسش‌های تراکنش بومی را بررسی کنید. ارتقای دسترسی یا تلاش مجدد خودکار انجام نمی‌شود.")
	if err = c.confirm("Request this reviewed native package transaction?", "همین تراکنش بررسی‌شده بسته‌ها درخواست شود؟"); err != nil {
		return err
	}
	if !operatorTerminal() || c.in.Buffered() != 0 {
		return consoleInstallError("use the selected local interactive terminal with no queued input for the native package transaction; retained preview is not submission")
	}
	result, err := applyNativePackage(c.ctx, p, os.Stdin, os.Stderr)
	return errors.Join(err, c.show(result))
}
