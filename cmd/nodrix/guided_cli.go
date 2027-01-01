package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func registerUpdateSource(name, dir, mirror string) error {
	if os.Geteuid() != 0 {
		return os.ErrPermission
	}
	if !protocol.ValidID(name) || name == officialProfile || (dir == "") == (mirror == "") {
		return updateCLIError("Choose a local profile name and either -directory or -mirror.")
	}
	src := deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: dir}
	if dir != "" {
		if err := privatefs.TrustedDirectory(dir, 0); err != nil {
			return err
		}
	} else {
		u, err := url.Parse(mirror)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return updateCLIError("Use the HTTPS address of a trusted release directory.")
		}
		src = deployment.ArtifactSource{Kind: deployment.MirrorSource, Locator: mirror}
	}
	d, err := openUpdateDirectory(updateHome)
	if err != nil {
		return err
	}
	lock, err := d.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	p, err := d.profiles()
	if err != nil {
		return err
	}
	delete(p, officialProfile)
	p[name] = src
	return d.write("sources.json", p)
}
func updateCLIError(message string) error {
	return diagnostic.Known("updates.command", "validation", errors.New(message))
}
func safeUpdateText(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) {
			return -1
		}
		return r
	}, s)
}

type updateClient func(context.Context, updateCall) (updateSnapshot, error)

func runGuidedCLI(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	return guidedCLI(ctx, args, in, out, callUpdateService)
}
func guidedCLI(ctx context.Context, args []string, in io.Reader, out io.Writer, call updateClient) error {
	f := flag.NewFlagSet("nodrix update", flag.ContinueOnError)
	f.SetOutput(out)
	lang := f.String("lang", "en", "en or fa")
	check := f.Bool("check", false, "Check releases without installing")
	source := f.String("source", "", "Select and save a trusted source profile")
	channel := f.String("channel", "", "Select and save stable or preview")
	status := f.String("status", "", "Inspect a Controller operation")
	resume := f.String("resume", "", "Reconcile an interrupted Controller operation")
	enable := f.Bool("enable", false, "Enable the installed Controller's local update socket")
	profile := f.String("add-source", "", "Register a trusted source on this host")
	dir := f.String("directory", "", "Absolute path of a local release directory")
	mirror := f.String("mirror", "", "HTTPS base of a trusted mirror")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	localize := func(en, fa string) string {
		if *lang == "fa" {
			return fa
		}
		return en
	}
	actions := 0
	for _, on := range []bool{*enable, *profile != "" || *dir != "" || *mirror != "", *status != "", *resume != "", *check || *source != "" || *channel != ""} {
		if on {
			actions++
		}
	}
	if f.NArg() != 0 || actions > 1 || (*lang != "en" && *lang != "fa") {
		return updateCLIError("Use nodrix update -help to select one action.")
	}
	if *enable {
		if err := installUpdateService(ctx); err != nil {
			return err
		}
		fmt.Fprintln(out, localize("Local Controller updates enabled.", "به‌روزرسانی محلی کنترلر فعال شد."))
		return nil
	}
	if *profile != "" || *dir != "" || *mirror != "" {
		if err := registerUpdateSource(*profile, *dir, *mirror); err != nil {
			return err
		}
		fmt.Fprintln(out, localize("Local source saved.", "منبع در این میزبان ذخیره شد."), *profile)
		return nil
	}
	id := *status
	if *resume != "" {
		id = *resume
	}
	if id != "" && !validControllerOperation(id) {
		return updateCLIError("Use the Controller operation ID shown at confirmation.")
	}
	request := func(q updateCall) (updateSnapshot, error) {
		s, e := call(ctx, q)
		if e == nil && s.Error != "" {
			fmt.Fprintln(out, localize("Update request could not proceed.", "درخواست به‌روزرسانی انجام نشد."), safeUpdateText(s.Error))
			e = updateCLIError("Check the selected profile and current operation before retrying.")
		}
		return s, e
	}
	if id == "" {
		q := updateCall{Action: "check"}
		if *source != "" || *channel != "" {
			s, e := request(updateCall{Action: "status"})
			if e != nil {
				return e
			}
			q.Action = "preferences"
			q.Preference = s.Catalog.updatePreference
			if *source != "" {
				q.Preference.Source = *source
			}
			if *channel != "" {
				q.Preference.Channel = *channel
			}
		}
		fmt.Fprintln(out, localize("Checking Controller releases…", "در حال بررسی نسخه‌های کنترلر…"))
		s, e := request(q)
		if e != nil {
			return e
		}
		c := s.Catalog
		fmt.Fprintln(out, localize("Running build", "نسخهٔ فعال"), safeUpdateText(s.Version))
		fmt.Fprintln(out, localize("Channel and source", "کانال و منبع"), c.Channel, c.Source, c.Checked.Format(time.RFC3339))
		if c.Failure != "" {
			fmt.Fprintln(out, localize("Check unavailable", "بررسی در دسترس نیست"), c.Failure)
			return updateCLIError("Check the selected source. No installation started.")
		}
		r := c.Release
		state := r.State(s.Version, s.Current)
		fmt.Fprintln(out, localize("Target", "نسخهٔ مقصد"), safeUpdateText(r.Release.Version), r.Release.OS, r.Release.Arch, state, safeUpdateText(r.Reason))
		if r.Notes != "" {
			fmt.Fprintln(out, safeUpdateText(r.Notes))
		}
		if *check || state == "current" || state == "newer" {
			return nil
		}
		if state != "available" || s.Current.Bytes <= 0 {
			return updateCLIError("A compatible release and a verified active Controller are required.")
		}
		choice := c.choice(s.Current)
		id = choice.Operation
		fmt.Fprintln(out, "SHA-256", choice.Target.Identity.SHA256)
		fmt.Fprintln(out, localize("Automatic database backup", "پشتیبان خودکار پایگاه داده"), guidedControllerBackupDir)
		fmt.Fprintln(out, localize("The panel will briefly disconnect. Agents and tunnel engines keep their versions. The previous build will be restored if safe.", "اتصال پنل برای مدت کوتاهی قطع می‌شود. نسخهٔ ایجنت‌ها و موتورهای تونل تغییر نمی‌کند. اگر بازگشت امن باشد، در صورت خطا نسخهٔ قبلی فعال می‌شود."))
		fmt.Fprintln(out, "nodrix update -status", id)
		fmt.Fprint(out, localize("Update this Controller? [y/N] ", "این کنترلر به‌روزرسانی شود؟ [y/N] "))
		line, e := bufio.NewReader(in).ReadString('\n')
		answer := strings.ToLower(strings.TrimSpace(line))
		if e != nil || !(answer == "y" || answer == "yes" || answer == "بله") {
			fmt.Fprintln(out, localize("Cancelled. No installation started.", "لغو شد. نصب شروع نشد."))
			return nil
		}
		if _, e = request(updateCall{Action: "apply", Choice: choice}); e != nil {
			return e
		}
	} else if *resume != "" {
		if _, e := request(updateCall{Action: "reconcile", Operation: id}); e != nil {
			return e
		}
	}
	last := ""
	for {
		s, e := request(updateCall{Action: "status"})
		if e != nil {
			return e
		}
		r, ok := s.receipt(id)
		if !ok {
			return updateCLIError("Controller operation not found.")
		}
		if last != r.State {
			fmt.Fprintln(out, id, r.State, safeUpdateText(r.Target.Version), safeUpdateText(r.Reason))
			if r.Backup != "" {
				fmt.Fprintln(out, localize("Backup", "پشتیبان"), r.Backup)
			}
			if r.RecoveryOperation != "" {
				fmt.Fprintln(out, localize("Recovery", "بازیابی"), r.RecoveryOperation)
			}
			last = r.State
		}
		if r.State == "recovery_required" {
			fmt.Fprintln(out, localize("Inspect the current service and backup before reconciling this operation.", "پیش از ادامه، سرویس فعلی و پشتیبان را بررسی کنید."))
			fmt.Fprintln(out, "nodrix update -resume", id)
			return updateCLIError("Recovery needs verification.")
		}
		if *status != "" || r.State == "verified" {
			return nil
		}
		if !r.pending() {
			return updateCLIError("The requested build was not activated. Check the operation result.")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
