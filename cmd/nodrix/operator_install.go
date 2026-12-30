package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

func consoleInstallError(detail string) error {
	return diagnostic.Known("console.install", "validation", errors.New(detail))
}

func (c *operatorConsole) absPath(en, fa, fallback string) (string, error) {
	for {
		v, err := c.required(en, fa, fallback)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(v) {
			return filepath.Clean(v), nil
		}
		c.line("Use an absolute local path.", "مسیر محلی مطلق را وارد کنید.")
	}
}

func (c *operatorConsole) digest(en, fa string) (string, error) {
	for {
		v, err := c.required(en, fa, "")
		if err != nil {
			return "", err
		}
		if protocol.ValidDigest(v) {
			return v, nil
		}
		c.line("Enter an accepted SHA-256 (64 lowercase hexadecimal characters).", "SHA-256 تأییدشده (۶۴ کاراکتر هگز کوچک) را وارد کنید.")
	}
}

func (c *operatorConsole) installRole() (deployment.Role, error) {
	for {
		v, err := c.required("Application role: controller / agent", "نقش برنامه: controller / agent", c.role)
		if err != nil {
			return "", err
		}
		if v == "controller" || v == "agent" {
			return deployment.Role(v), nil
		}
		c.line("Choose controller or agent.", "controller یا agent را انتخاب کنید.")
	}
}

// Compose the existing installation plan from explicit operator inputs.
// The selected config/unit are not generated or installed implicitly.
// Existing account lookup is not creation, elevation or permission change.
func (c *operatorConsole) createInstallPlan() error {
	return c.createInstallPlanFrom(false)
}

func (c *operatorConsole) createInstallPlanFrom(release bool) error {
	role, err := c.installRole()
	if err != nil {
		return err
	}
	store, err := c.absPath("Version store", "محل Version Store", "/usr/local/libexec/nodrix")
	if err != nil {
		return err
	}
	conf, err := c.absPath("Prepared application configuration", "پیکربندی آماده برنامه", "/etc/nodrix/"+string(role)+".json")
	if err != nil {
		return err
	}
	unitPath, err := c.absPath("Exact selected destination unit", "مسیر دقیق سرویس مقصد", "/etc/systemd/system/nodrix-"+string(role)+".service")
	if err != nil {
		return err
	}
	adopt, err := c.ask("Adopt an existing exact compatible unit? (yes/no)", "سرویس سازگار موجود پذیرفته شود؟ (yes/no)", "no")
	if err != nil {
		return err
	}
	if adopt != "yes" && adopt != "no" {
		return consoleInstallError("select yes or no")
	}
	unitSource := unitPath
	if adopt != "yes" {
		unitSource, err = c.absPath("Reviewed local unit source", "فایل سرویس محلی بررسی‌شده", "")
		if err != nil {
			return err
		}
	}
	raw, err := readLocalUnitSource(unitSource)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return consoleInstallError("selected unit source is missing or empty")
	}
	unitIdentity, err := artifact.Hash(c.ctx, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	// Present the selected nonsecret identity and actual service account;
	// do not echo arbitrary unit contents (which may contain credentials).
	fmt.Fprintln(c.out, "unit_sha256:", unitIdentity.SHA256, "bytes:", unitIdentity.Bytes)
	accountDefault := "nodrix-controller"
	groupDefault := accountDefault
	if role == deployment.AgentRole {
		accountDefault, groupDefault = "root", "nodrix-local"
	}
	account, err := c.required("Existing execution account", "حساب اجرای موجود", accountDefault)
	if err != nil {
		return err
	}
	u, err := user.Lookup(account)
	if err != nil {
		return diagnostic.Wrap("console.install.account", err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return diagnostic.Wrap("console.install.uid", err)
	}
	group, err := c.required("Existing execution group", "گروه اجرای موجود", groupDefault)
	if err != nil {
		return err
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return diagnostic.Wrap("console.install.group", err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return diagnostic.Wrap("console.install.gid", err)
	}
	var selected localLifecyclePlan
	if release {
		path, err := c.absPath("Protected exact release selection and acquisition sources", "فایل خصوصی انتخاب دقیق نسخه و منابع دریافت", "")
		if err != nil {
			return err
		}
		var source struct {
			Release        *deployment.ReleaseExecutable  `json:"release,omitempty"`
			Sources        []deployment.ArtifactSource    `json:"sources,omitempty"`
			ReleaseInstall *deployment.ReleaseInstallPlan `json:"release_install,omitempty"`
		}
		raw, err := readIdentityPrivate(path)
		if err != nil {
			return err
		}
		if err = decodeConfig(bytes.NewReader(raw), &source); err != nil {
			return consoleInstallError("review protected release selection")
		}
		if (source.Release == nil) == (source.ReleaseInstall == nil) {
			return consoleInstallError("select exactly one release acquisition method")
		}
		selected.Release, selected.Sources, selected.ReleaseInstall = source.Release, source.Sources, source.ReleaseInstall
	} else {
		source, err := c.absPath("Independently accepted local executable", "فایل اجرایی محلی تأییدشده", "")
		if err != nil {
			return err
		}
		expected, err := c.digest("Accepted executable SHA-256", "SHA-256 تأییدشده فایل اجرایی")
		if err != nil {
			return err
		}
		obs, err := deployment.Observe(c.ctx, source, nil)
		if err != nil {
			return err
		}
		if obs.Disk.File == nil || obs.Disk.File.Identity.SHA256 != expected {
			return consoleInstallError("selected executable does not match independently accepted SHA-256")
		}
		selected.Artifact, selected.Source = obs.Disk.File.Identity, source
	}
	operation, err := c.required("New or retained exact operation ID", "شناسه دقیق عملیات جدید یا ثبت‌شده", diagnostic.NewRequestID())
	if err != nil {
		return err
	}
	if !protocol.ValidID(operation) {
		return consoleInstallError("invalid operation identity")
	}
	p := localLifecyclePlan{
		Store: store, Unit: &deployment.NativeUnitPlan{Fragment: deployment.UnitFragment{Role: role, Path: unitPath, Identity: unitIdentity}},
		UnitSource: unitSource, AdoptUnit: adopt == "yes", Artifact: selected.Artifact, Source: selected.Source, Release: selected.Release, Sources: selected.Sources, ReleaseInstall: selected.ReleaseInstall,
		Activation:       &localDeploymentPlan{Operation: operation, Binding: deployment.SystemdBinding{Role: role, Unit: filepath.Base(unitPath), Config: conf, UID: uint32(uid), GID: uint32(gid)}},
		RetainWorkerPlan: true,
	}
	if p.AdoptUnit {
		p.UnitSource = ""
	}
	if role == deployment.ControllerRole {
		panel, err := c.ask("Optional prepared panel configuration path", "مسیر اختیاری پیکربندی آماده پنل", "")
		if err != nil {
			return err
		}
		if panel != "" {
			if !filepath.IsAbs(panel) {
				return consoleInstallError("select absolute panel configuration")
			}
			p.Activation.Binding.Arguments = []string{"controller", "-config", conf, "-panel-config", panel}
		}
	}
	preview, err := prepareLocalInstallation(c.ctx, p, nil, true)
	if e := c.show(preview); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	p.ExpectedConfiguration = preview.Inspection.Configuration
	destination, err := c.absPath("New private plan directory (not an existing directory)", "پوشه خصوصی جدید برای برنامه نصب", "")
	if err != nil {
		return err
	}
	if err = c.confirm("Save this exact plan only (no installation or activation)?", "فقط برنامه دقیق ذخیره شود (بدون نصب یا اجرا)؟"); err != nil {
		return err
	}
	published, err := privatefs.Publish(c.ctx, destination, "console.install_plan", ".nodrix-install-", func(root *os.Root, _ string) error {
		return privatefs.WriteFile(root, "plan.json", 0600, func(w io.Writer) error { return emitRecovery(w, p) })
	})
	if published {
		fmt.Fprintln(c.out, "plan:", strconv.Quote(filepath.Join(destination, "plan.json")))
	}
	return err
}

func (c *operatorConsole) installPlan() error {
	path, err := c.absPath("Protected installation plan JSON", "مسیر برنامه نصب JSON محافظت‌شده", "")
	if err != nil {
		return err
	}
	var p localLifecyclePlan
	if err = readSelectedConfig(path, &p); err != nil {
		return err
	}
	if p.SourceTimeout < 0 {
		return consoleInstallError("source timeout must be nonnegative")
	}
	var client *http.Client
	if p.SourceTimeout > 0 {
		client = &http.Client{Timeout: time.Duration(p.SourceTimeout)}
	}
	// The guide intentionally retains exact worker intent for later
	// reconciliation; it is not a second worker or activation record.
	p.RetainWorkerPlan = true
	preview, err := prepareLocalInstallation(c.ctx, p, client, true)
	if e := c.show(preview); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	p.ExpectedConfiguration = preview.Inspection.Configuration
	if err = c.confirm("Acquire/reuse selected bytes, prepare the unit and retain the worker plan (no activation)?", "دریافت یا استفاده مجدد فایل، آماده‌سازی سرویس و ثبت برنامه Worker (بدون اجرا)؟"); err != nil {
		return err
	}
	out, err := prepareLocalInstallation(c.ctx, p, client, false)
	if e := c.show(out); e != nil {
		return errors.Join(err, e)
	}
	if err == nil {
		c.line("Prepared, not activated. Use the retained worker status and explicit submit action.", "آماده شد اما اجرا نشده است. وضعیت Worker و ارسال صریح را بررسی کنید.")
	}
	return err
}

func (c *operatorConsole) updatePlan() error {
	path, err := c.absPath("Protected exact update / rollback preparation plan", "برنامه محافظت‌شده آماده‌سازی به‌روزرسانی یا بازگشت", "")
	if err != nil {
		return err
	}
	var p localLifecyclePlan
	if err = readSelectedConfig(path, &p); err != nil {
		return err
	}
	if p.Activation == nil || p.SourceTimeout < 0 || !filepath.IsAbs(p.Store) {
		return consoleInstallError("select exact activation, store and nonnegative timeout")
	}
	fmt.Fprintln(c.out, "operation:", strconv.Quote(p.Activation.Operation), "role:", p.Activation.Binding.Role, "unit:", strconv.Quote(p.Activation.Binding.Unit))
	if err = c.confirm("Acquire/reuse selected release and prepare exact update (no activation)?", "دریافت یا استفاده مجدد نسخه و آماده‌سازی به‌روزرسانی دقیق (بدون اجرا)؟"); err != nil {
		return err
	}
	store, err := deployment.OpenVersionStore(c.ctx, p.Store)
	if err != nil {
		return err
	}
	var client *http.Client
	if p.SourceTimeout > 0 {
		client = &http.Client{Timeout: time.Duration(p.SourceTimeout)}
	}
	out, err := prepareLocalUpdate(c.ctx, store, p, client)
	if e := c.show(out); e != nil {
		return errors.Join(err, e)
	}
	if err != nil {
		return err
	}
	if out.Plan == nil {
		return consoleInstallError("exact prepared update not established")
	}
	raw, err := json.Marshal(out.Plan)
	if err != nil {
		return err
	}
	worker, err := store.PrepareWorkerPlan(c.ctx, out.Plan.Operation, out.Plan.Target, raw)
	return errors.Join(err, c.show(worker))
}

func (c *operatorConsole) worker(action string) error {
	path, err := c.absPath("Existing version store", "Version Store موجود", "/usr/local/libexec/nodrix")
	if err != nil {
		return err
	}
	id, err := c.required("Exact operation ID", "شناسه دقیق عملیات", "")
	if err != nil {
		return err
	}
	if action == "status" {
		return runDeploymentWorker(c.ctx, []string{"-store", path, "-status", id}, c.out)
	}
	store, err := deployment.OpenVersionStore(c.ctx, path)
	if err != nil {
		return err
	}
	plan, err := store.ObserveWorkerPlan(c.ctx, id)
	if err != nil {
		return err
	}
	if err = c.show(plan); err != nil {
		return err
	}
	if action == "prepared" {
		return nil
	}
	if err = c.confirm("Submit the exact retained worker to the native manager? This can activate/restart the selected application.", "Worker دقیق ثبت‌شده به مدیر سرویس ارسال شود؟ این کار می‌تواند برنامه انتخابی را اجرا یا Restart کند."); err != nil {
		return err
	}
	err = runDeploymentWorker(c.ctx, []string{"-plan", plan.Plan, "-plan-sha256", plan.PlanIdentity.SHA256, "-schedule", "-worker-sha256", plan.Worker.SHA256, "-worker-bytes", strconv.FormatInt(plan.Worker.Bytes, 10)}, c.out)
	c.line("Inspect the durable activation record before repeating an uncertain submission.", "پیش از تکرار ارسال نامشخص، وضعیت ثبت‌شده Activation را بررسی کنید.")
	return err
}

type installMenuAction struct {
	en, fa, action string
	effect         bool
}

func (c *operatorConsole) nativeLifecycle(a installMenuAction) error {
	path, err := c.absPath("Protected native lifecycle or retained activation plan", "برنامه محافظت‌شده چرخه عمر یا Activation ثبت‌شده", "")
	if err != nil {
		return err
	}
	// Decode exactly once and invoke the same typed consumer; a changed
	// source plan after confirmation cannot silently change the selected action.
	raw, err := consoleReadDocument(path)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	var p localLifecyclePlan
	if _, worker := fields["operation"]; worker {
		var selected localDeploymentPlan
		if err = decodeConfig(bytes.NewReader(raw), &selected); err != nil {
			return err
		}
		if selected.OwnedUnit == nil || selected.ExpectedRequest == nil {
			return consoleInstallError("select a prepared activation with exact owned unit")
		}
		p.Store, p.Unit, p.Binding = selected.Store, selected.OwnedUnit, &selected.Binding
	} else if err = decodeConfig(bytes.NewReader(raw), &p); err != nil {
		return err
	}
	if p.Unit == nil {
		return consoleInstallError("select an exact native unit")
	}
	fmt.Fprintln(c.out, "store:", strconv.Quote(p.Store), "unit:", strconv.Quote(p.Unit.Fragment.Path), "SHA256:", p.Unit.Fragment.Identity.SHA256)
	if p.Binding != nil {
		fmt.Fprintln(c.out, "role:", p.Binding.Role, "effective unit SHA256:", p.Binding.EffectiveUnit.SHA256)
	}
	if a.effect {
		if err = c.confirm("Apply this selected native lifecycle operation?", "عملیات انتخاب‌شده چرخه عمر سرویس انجام شود؟"); err != nil {
			return err
		}
	}
	return runLocalLifecyclePlan(c.ctx, p, a.action, c.out)
}

func (c *operatorConsole) enrollment() error {
	path, err := c.absPath("Existing Agent configuration", "پیکربندی Agent موجود", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig))
	if err != nil {
		return err
	}
	expiry, err := c.registrationExpirySelection()
	if err != nil {
		return err
	}
	uid, err := c.required("Selected service UID", "شناسه کاربر سرویس (UID)", strconv.Itoa(os.Geteuid()))
	if err != nil {
		return err
	}
	gid, err := c.required("Selected service GID", "شناسه گروه سرویس (GID)", strconv.Itoa(os.Getegid()))
	if err != nil {
		return err
	}
	c.line("Copy the registration document to the authorized Controller. No Agent installation or registration is performed here.", "سند ثبت را در Controller مجاز کپی کنید. در این مرحله Agent نصب یا ثبت نمی‌شود.")
	return runEnrollmentCommand(c.ctx, []string{"export", "-config", path, "-uid", uid, "-gid", gid, "-expires-at", expiry}, c.out, c.out)
}

func (c *operatorConsole) installMenu() error {
	actions := []installMenuAction{
		{"Create a first-install plan (local accepted artifact)", "ساخت برنامه نصب اولیه (فایل محلی تأییدشده)", "create", false},
		{"Preview and prepare a selected install plan", "پیش‌نمایش و آماده‌سازی برنامه نصب انتخابی", "install", false},
		{"Prepare exact update / compatible rollback", "آماده‌سازی به‌روزرسانی یا بازگشت سازگار", "update", false},
		{"Inspect retained worker intent", "مشاهده برنامه ثبت‌شده Worker", "prepared", false},
		{"Submit retained worker", "ارسال Worker ثبت‌شده", "schedule", true},
		{"Activation status / reconciliation", "وضعیت اجرا و تطبیق", "status", false},
		{"Prepare ordinary enrollment registration", "آماده‌سازی اطلاعات ثبت نود", "enrollment", false},
		{"Inspect owned unit", "مشاهده سرویس تحت مالکیت", "unit-status", false},
		{"Enable selected application unit", "فعال‌سازی سرویس هنگام Boot", "unit-enable", true},
		{"Disable selected application unit", "غیرفعال‌سازی سرویس هنگام Boot", "unit-disable", true},
		{"Stop selected application unit", "توقف سرویس انتخاب‌شده", "unit-stop", true},
		{"Detach exact owned unit", "قطع مالکیت سرویس انتخاب‌شده", "unit-detach", true},
		{"Remove exact stopped owned unit", "حذف سرویس متوقف‌شده تحت مالکیت", "unit-remove", true},
		{"Prepare new Controller / Agent configuration", "آماده‌سازی پیکربندی جدید Controller یا Agent", "configuration", false},
		{"Create first-install plan (accepted release / mirrors)", "ساخت برنامه نصب اولیه (نسخه و Mirrorهای تأییدشده)", "create-release", false},
		{"Prepare Node-local identity and CSR", "آماده‌سازی هویت محلی نود و CSR", "identity-prepare", false},
		{"Finalize Node identity with issued certificate", "تکمیل هویت نود با گواهی صادرشده", "identity-finalize", false},
		{"Prepare optional new Controller trust", "آماده‌سازی اختیاری Trust جدید کنترلر", "controller-trust", false},
		{"Issue selected Node certificate (dedicated issuer)", "صدور گواهی نود انتخابی (صادرکننده مستقل)", "identity-issue", false},
		{"Observe and prepare missing native packages", "بررسی و آماده‌سازی بسته‌های بومی ناموجود", "native-package", false},
		{"Recover existing Agent identity / management routes", "بازیابی هویت و مسیر مدیریت Agent موجود", "agent-recovery", false},
	}
	page := 0
	for {
		var rows []string
		for i, a := range actions {
			rows = append(rows, fmt.Sprintf("%2d. %s", i+1, c.tr(a.en, a.fa)))
		}
		v, err := c.menuChoice(&page, "Installation & setup", "نصب و راه‌اندازی", rows, c.tr("0. Back / exit", "0. بازگشت یا خروج"), c.tr("Select (/back)", "انتخاب (/back)"))
		if err != nil {
			return err
		}
		if n, e := consoleNumber(v); e == nil && n == 0 {
			return nil
		}
		n, e := consoleNumber(strings.TrimSpace(v))
		if e != nil || n < 1 || n > len(actions) {
			c.line("Unknown selection.", "انتخاب نامعتبر است.")
			if _, e = c.ask("Enter to continue", "برای ادامه Enter بزنید", ""); e != nil {
				return e
			}
			continue
		}
		a := actions[n-1]
		switch a.action {
		case "create":
			err = c.createInstallPlan()
		case "create-release":
			err = c.createInstallPlanFrom(true)
		case "configuration":
			err = c.createConfiguration()
		case "identity-prepare":
			err = c.prepareIdentity()
		case "identity-finalize":
			err = c.finalizeIdentity()
		case "controller-trust":
			err = c.controllerTrust()
		case "identity-issue":
			err = c.issueIdentity()
		case "native-package":
			err = c.nativePackages()
		case "install":
			err = c.installPlan()
		case "update":
			err = c.updatePlan()
		case "prepared", "schedule", "status":
			err = c.worker(a.action)
		case "enrollment":
			err = c.enrollment()
		case "agent-recovery":
			err = c.preparedAgentRecovery()
		default:
			err = c.nativeLifecycle(a)
		}
		if errors.Is(err, io.EOF) || c.ctx.Err() != nil {
			return err
		}
		if errors.Is(err, errConsoleBack) {
			continue
		}
		if err != nil {
			c.result(nil, err)
		}
		if _, err = c.ask("Enter to return (/back)", "برای بازگشت Enter بزنید (/back)", ""); err != nil && !errors.Is(err, errConsoleBack) {
			return err
		}
	}
}
