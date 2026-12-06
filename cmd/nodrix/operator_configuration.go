package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func (c *operatorConsole) positive(en, fa, fallback string, durationValue bool) (any, error) {
	for {
		v, err := c.required(en, fa, fallback)
		if err != nil {
			return nil, err
		}
		if durationValue {
			if d, e := time.ParseDuration(v); e == nil && d > 0 {
				return v, nil
			}
		} else if n, e := strconv.ParseInt(v, 10, 64); e == nil && n > 0 {
			return n, nil
		}
		c.line("Select a positive value in the indicated format.", "مقدار مثبت با قالب مشخص‌شده وارد کنید.")
	}
}

func (c *operatorConsole) optionalAbsolute(en, fa string) (string, error) {
	for {
		v, err := c.ask(en, fa, "")
		if err != nil || v == "" {
			return v, err
		}
		if filepath.IsAbs(v) {
			return filepath.Clean(v), nil
		}
		c.line("Use an absolute path, or leave empty.", "مسیر مطلق یا مقدار خالی وارد کنید.")
	}
}

func (c *operatorConsole) nativePath(name, en, fa string) (string, error) {
	fallback := ""
	if p, err := exec.LookPath(name); err == nil && filepath.IsAbs(p) {
		fallback = p
		fmt.Fprintln(c.out, c.tr("Discovered executable candidate:", "فایل اجرایی موجود:"), strconv.Quote(p))
	} else {
		fmt.Fprintln(c.out, c.tr("Executable not discovered; locate or provision the selected component:", "فایل اجرایی پیدا نشد؛ مسیر موجود یا آماده‌سازی مؤلفه انتخابی را مشخص کنید:"), name)
	}
	return c.absPath(en, fa, fallback)
}

// The optional complete native sections use the application's existing
// decoder. They cannot silently replace the choices already made in
// the guide. The operator may instead use a complete structured plan.
func mergeConfigurationSections(fields map[string]any, raw []byte) error {
	var extra map[string]json.RawMessage
	if err := decodeConfig(bytes.NewReader(raw), &extra); err != nil || extra == nil {
		return consoleInstallError("select a valid protected JSON object of additional configuration fields")
	}
	for key := range extra {
		for existing := range fields {
			if strings.EqualFold(existing, key) {
				return consoleInstallError("additional fields overlap guided selections")
			}
		}
	}
	for key, value := range extra {
		fields[key] = value
	}
	return nil
}

func (c *operatorConsole) createConfiguration() error {
	role, err := c.installRole()
	if err != nil {
		return err
	}
	mode := "controller"
	if role == deployment.AgentRole {
		mode, err = c.choice("Agent mode", "حالت Agent", []string{"local-only", "enrolled", "identity-template"}, "local-only")
		if err != nil {
			return err
		}
	}
	fields := map[string]any{}
	epochDefault := ""
	if role == deployment.ControllerRole || mode == "local-only" {
		epochDefault = diagnostic.NewRequestID()
	}
	epoch, err := c.required("Selected epoch (existing Controller epoch when enrolling)", "Epoch انتخابی (برای ثبت نود، Epoch کنترلر موجود)", epochDefault)
	if err != nil {
		return err
	}
	fields["epoch"] = epoch
	socket, err := c.absPath("Local owner socket", "سوکت محلی مالک", "/run/nodrix-"+string(role)+"/"+string(role)+".sock")
	if err != nil {
		return err
	}
	fields["socket"] = socket
	fields["request_bytes"], err = c.positive("Request bytes", "بودجه درخواست (بایت)", "1048576", false)
	if err != nil {
		return err
	}
	if role == deployment.ControllerRole || mode != "local-only" {
		fields["request_timeout"], err = c.positive("Request timeout (e.g. 5s)", "مهلت درخواست (مثلاً 5s)", "5s", true)
		if err != nil {
			return err
		}
	}
	if role == deployment.ControllerRole {
		fields["listen"], err = c.required("Management TLS listen host:port", "آدرس مدیریت TLS به‌شکل host:port", "127.0.0.1:7443")
		if err != nil {
			return err
		}
		// DSN may contain credentials. Never echo it as a prompt/default.
		file, e := c.optionalAbsolute("Private DSN text file (empty: selected runtime environment)", "فایل خصوصی DSN (خالی: محیط اجرای انتخابی)")
		if e != nil {
			return e
		}
		fields["dsn"] = ""
		if file != "" {
			secret, e := readIdentityPrivate(file)
			if e != nil {
				return e
			}
			fields["dsn"] = strings.TrimSpace(string(secret))
		}
		owners := []uint32{}
		for {
			value, e := c.ask("Additional local owner UID (empty: done; root already authorized)", "UID مالک محلی اضافی (خالی: پایان؛ root مجاز است)", "")
			if e != nil {
				return e
			}
			if value == "" {
				break
			}
			n, e := strconv.ParseUint(value, 10, 32)
			if e != nil {
				c.line("Enter a numeric UID.", "UID عددی وارد کنید.")
				continue
			}
			owners = append(owners, uint32(n))
		}
		fields["local_owners"] = owners
	} else {
		fields["node"], err = c.required("Node ID", "شناسه نود", "")
		if err != nil {
			return err
		}
		fields["journal"], err = c.absPath("Journal database", "پایگاه‌داده Journal", "/var/lib/nodrix-agent/journal.db")
		if err != nil {
			return err
		}
		fields["grant_file"], err = c.optionalAbsolute("Existing local grant file (empty: root only)", "فایل مجوز محلی موجود (خالی: فقط root)")
		if err != nil {
			return err
		}
		fields["effect_timeout"], err = c.positive("Effect timeout (e.g. 60s)", "مهلت عملیات (مثلاً 60s)", "60s", true)
		if err != nil {
			return err
		}
		fields["controller_url"] = ""
		if mode != "local-only" {
			fields["controller_url"], err = c.required("Selected Controller HTTPS URL (no credentials)", "نشانی HTTPS کنترلر (بدون اطلاعات محرمانه)", "")
			if err != nil {
				return err
			}
			fields["poll_interval"], err = c.positive("Poll interval (e.g. 2s)", "فاصله Poll (مثلاً 2s)", "2s", true)
			if err != nil {
				return err
			}
			fields["parallelism"], err = c.positive("Selected parallelism", "تعداد عملیات هم‌زمان", "1", false)
			if err != nil {
				return err
			}
			if mode == "enrolled" {
				fields["join_file"], err = c.absPath("Existing join credential path", "مسیر Join موجود", "")
				if err != nil {
					return err
				}
			}
		}
	}
	if mode != "local-only" {
		tls := map[string]string{}
		tls["ca"], err = c.absPath("Selected CA certificate path", "مسیر گواهی CA انتخابی", "")
		if err != nil {
			return err
		}
		if mode != "identity-template" {
			tls["cert"], err = c.absPath("Selected certificate path", "مسیر گواهی انتخابی", "")
			if err != nil {
				return err
			}
			tls["key"], err = c.absPath("Selected private key path", "مسیر کلید خصوصی انتخابی", "")
			if err != nil {
				return err
			}
		}
		if role == deployment.AgentRole {
			name, e := c.ask("Optional TLS server name (empty: URL hostname)", "نام اختیاری TLS سرور (خالی: نام میزبان URL)", "")
			if e != nil {
				return e
			}
			if name != "" {
				tls["server_name"] = name
			}
		}
		fields["tls"] = tls
	}
	if role == deployment.AgentRole {
		selected, e := c.choice("Local address and route adapter", "مؤلفه آدرس و مسیر محلی", []string{"yes", "no"}, "no")
		if e != nil {
			return e
		}
		fields["route_bindings"] = false
		fields["logical_address_ip"] = ""
		if selected == "yes" {
			fields["logical_address_ip"], err = c.nativePath("ip", "Selected ip executable", "فایل اجرایی ip انتخابی")
			if err != nil {
				return err
			}
			fields["route_bindings"] = true
		}
	}
	extra, err := c.optionalAbsolute("Optional protected JSON additional native sections", "فایل JSON خصوصی بخش‌های بومی تکمیلی (اختیاری)")
	if err != nil {
		return err
	}
	if extra != "" {
		raw, e := readIdentityPrivate(extra)
		if e != nil {
			return e
		}
		if e = mergeConfigurationSections(fields, raw); e != nil {
			return e
		}
	}
	raw, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return consoleInstallError("cannot encode selected configuration")
	}
	dir, err := c.absPath("New private configuration directory", "پوشه خصوصی جدید پیکربندی", "")
	if err != nil {
		return err
	}
	name, err := validateConfigurationPreparation(role, mode, raw, dir)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "role:", role, "mode:", mode, "configuration:", strconv.Quote(filepath.Join(dir, name)), "uid:", os.Geteuid(), "gid:", os.Getegid())
	if err = c.confirm("Publish configuration only, then observe available prerequisites (no service activation)?", "فقط پیکربندی ثبت و پیش‌نیازهای موجود بررسی شوند (بدون اجرای سرویس)؟"); err != nil {
		return err
	}
	r, err := prepareLocalConfiguration(c.ctx, role, mode, raw, dir)
	return errors.Join(err, c.show(r))
}

func (c *operatorConsole) prepareIdentity() error {
	dir, err := c.absPath("New private Node identity directory", "پوشه خصوصی جدید هویت نود", "")
	if err != nil {
		return err
	}
	template, err := c.absPath("Prepared Agent identity template", "قالب آماده هویت Agent", "")
	if err != nil {
		return err
	}
	ca, err := c.absPath("Selected Controller client CA", "گواهی CA کلاینت کنترلر", "")
	if err != nil {
		return err
	}
	uid := uint32(os.Geteuid())
	if err = c.confirm("Prepare Node-local identity and CSR under this account (no enrollment)?", "هویت محلی نود و CSR با حساب جاری آماده شوند (بدون ثبت در کنترلر)؟"); err != nil {
		return err
	}
	r, err := prepareNodeIdentity(c.ctx, localNodeIdentityPlan{Directory: dir, ConfigTemplate: template, ClientCA: ca, ExpectedUID: &uid})
	return errors.Join(err, c.show(r))
}

func (c *operatorConsole) finalizeIdentity() error {
	dir, err := c.absPath("Prepared Node identity directory", "پوشه هویت آماده نود", "")
	if err != nil {
		return err
	}
	sha, err := c.digest("Reviewed request SHA-256", "SHA-256 درخواست بررسی‌شده")
	if err != nil {
		return err
	}
	cert, err := c.absPath("Public client certificate from selected issuer", "گواهی عمومی کلاینت از صادرکننده انتخابی", "")
	if err != nil {
		return err
	}
	expiry, err := c.required("Registration expiration (RFC3339)", "انقضای ثبت نود (RFC3339)", "")
	if err != nil {
		return err
	}
	if err = c.confirm("Finalize this exact local identity (no Controller admission)?", "همین هویت محلی تکمیل شود (بدون پذیرش در کنترلر)؟"); err != nil {
		return err
	}
	r, err := finalizeLocalNodeIdentity(c.ctx, localNodeFinalizePlan{Directory: dir, RequestSHA256: sha, Certificate: cert, RegistrationExpiresAt: expiry})
	return errors.Join(err, c.show(r))
}
