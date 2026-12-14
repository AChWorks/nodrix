package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

func agentSetupText(lang string) func(string, string) string {
	return func(en, fa string) string {
		if lang == "fa" {
			return fa
		}
		return en
	}
}

// Only the terminal presentation selects input here. Never read the
// invitation from an echoed prompt, a remote SSH command, or logs.
type agentSetupGuide struct {
	ctx  context.Context
	out  io.Writer
	lang string
	read func(context.Context, string, bool) ([]byte, error)
}

func (g agentSetupGuide) ask(en, fa string, secret bool, valid func(string) bool) (string, error) {
	tr := agentSetupText(g.lang)
	for {
		if err := g.ctx.Err(); err != nil {
			return "", err
		}
		raw, err := g.read(g.ctx, tr(en, fa)+": ", secret)
		v := strings.TrimSpace(string(raw))
		clear(raw)
		if err != nil {
			return "", err
		}
		if v == "/back" {
			return "", errConsoleBack
		}
		if valid(v) {
			return v, nil
		}
		fmt.Fprintln(g.out, tr("Invalid selection. Try again or enter /back.", "انتخاب نامعتبر است؛ دوباره تلاش کنید یا /back را وارد کنید."))
	}
}

func (g agentSetupGuide) selectSetup(s agentSetupSelection, pending bool, existingRole bool) (agentSetupSelection, error) {
	tr := agentSetupText(g.lang)
	fmt.Fprintln(g.out, tr("NODRIX | Agent installation", "NODRIX | نصب Agent"))
	fmt.Fprintln(g.out, tr("The same verified installer is used for every option. /back cancels before changes.", "همه گزینه‌ها از همان نصب‌کننده تأییدشده استفاده می‌کنند. /back پیش از تغییرات خارج می‌شود."))
	if pending {
		fmt.Fprintln(g.out, tr("A prepared Node identity already exists. Keep it and finish the original enrollment.", "هویت آماده‌شده نود موجود است. آن را حفظ و عضویت اولیه را تکمیل کنید."))
	}
	fmt.Fprintln(g.out, tr("1. Install & Join (Controller invitation)", "1. نصب و عضویت (دعوت‌نامه Controller)"))
	if !pending {
		fmt.Fprintln(g.out, tr("2. Prepare from downloaded Controller profile", "2. آماده‌سازی با پروفایل دریافتی Controller"))
		fmt.Fprintln(g.out, tr("3. Local-only Agent", "3. Agent مستقل و محلی"))
		fmt.Fprintln(g.out, tr("4. Prepare identity for an external issuer", "4. آماده‌سازی هویت برای صادرکننده گواهی"))
	}
	fmt.Fprintln(g.out, tr("5. Finish with downloaded Controller response", "5. تکمیل با پاسخ دریافتی Controller"))
	fmt.Fprintln(g.out, tr("6. Finish with issued client certificate", "6. تکمیل با گواهی کلاینت صادرشده"))
	fmt.Fprintln(g.out, tr("7. Install / reconcile existing configuration", "7. نصب / تطبیق پیکربندی موجود"))
	fmt.Fprintln(g.out, tr("0. Exit", "0. خروج"))
	if existingRole && !pending {
		fmt.Fprintln(g.out, tr("An Agent service was discovered. Use nodrix enrollment export to connect an already installed Agent, or select its actual configuration to resume installation. Preserve its identity.", "سرویس Agent موجود شناسایی شد؛ برای اتصال Agent نصب‌شده از nodrix enrollment export استفاده کنید یا برای ادامه نصب پیکربندی واقعی آن را انتخاب کنید. هویت موجود را حفظ کنید."))
	}
	v, err := g.ask("Select", "انتخاب", false, func(v string) bool {
		n, e := consoleNumber(v)
		return e == nil && (n == 0 || n == 1 || n == 5 || n == 6 || n == 7 || !pending && n >= 2 && n <= 4)
	})
	if err != nil {
		return s, err
	}
	choice, _ := consoleNumber(v)
	absolute := func(v string) bool { return filepath.IsAbs(v) }
	optional := func(string) bool { return true }
	switch choice {
	case 0:
		return s, errConsoleBack
	case 1:
		s.Join, err = g.ask("Paste the private invitation (hidden)", "دعوت‌نامه خصوصی را وارد کنید (پنهان)", true, func(v string) bool { _, e := decodeIndependentJoinCode(v); return e == nil })
	case 2:
		s.PrepareProfile, err = g.ask("Downloaded profile path", "مسیر پروفایل دریافتی", false, absolute)
	case 3, 4:
		s.Mode = "local-only"
		if choice == 4 {
			s.Mode = "external-issuer"
		}
		s.Node, err = g.ask("Node ID", "شناسه نود", false, protocol.ValidID)
		if err != nil {
			return s, err
		}
		if choice == 3 {
			fmt.Fprintln(g.out, tr("Local-only operation needs no Controller or certificate. If you plan to enroll later, select that Controller's actual epoch now; an independent epoch is not automatically interchangeable.", "عملیات محلی به Controller یا گواهی نیاز ندارد. اگر قصد عضویت بعدی دارید، Epoch واقعی همان Controller را اکنون انتخاب کنید؛ Epoch مستقل به‌طور خودکار قابل جایگزینی نیست."))
			s.Epoch, err = g.ask("Existing planned Controller epoch (Enter to generate an independent local epoch)", "Epoch کنترلر موردنظر (برای تولید Epoch مستقل محلی Enter بزنید)", false, func(v string) bool { return v == "" || protocol.ValidID(v) })
			break
		}
		fmt.Fprintln(g.out, tr("Use the Controller's actual machine HTTPS endpoint, epoch and public CA files obtained through an independently trusted channel. A URL alone does not establish trust or admission.", "نشانی HTTPS مدیریت، Epoch واقعی و فایل‌های عمومی CA را از مسیر قابل اعتماد دریافت کنید؛ نشانی به‌تنهایی اعتماد یا عضویت ایجاد نمی‌کند."))
		s.ControllerURL, err = g.ask("Canonical Controller HTTPS URL", "نشانی HTTPS مدیریت Controller", false, func(v string) bool { return v != "" })
		if err != nil {
			return s, err
		}
		s.Epoch, err = g.ask("Exact Controller epoch", "Epoch واقعی Controller", false, protocol.ValidID)
		if err != nil {
			return s, err
		}
		s.ServerCA, err = g.ask("Trusted public server CA file", "فایل عمومی CA سرور مورد اعتماد", false, absolute)
		if err != nil {
			return s, err
		}
		s.ClientCA, err = g.ask("Trusted public client CA file", "فایل عمومی CA کلاینت مورد اعتماد", false, absolute)
		if err != nil {
			return s, err
		}
		s.ServerName, err = g.ask("TLS server name (Enter to use URL hostname)", "نام TLS سرور (پیش‌فرض نام میزبان URL)", false, optional)
		if err != nil {
			return s, err
		}
		s.ManagementDialAddress, err = g.ask("Management route host:port (Enter for canonical direct path)", "مسیر مدیریت host:port (برای مسیر مستقیم Enter)", false, optional)
	case 5:
		s.FinishProfile, err = g.ask("Downloaded response path", "مسیر پاسخ دریافتی", false, absolute)
	case 6:
		s.FinishCertificate, err = g.ask("Issued public client certificate file", "مسیر گواهی عمومی کلاینت", false, absolute)
		if err != nil {
			return s, err
		}
		s.ExpiresAt, err = g.ask("Registration expiry RFC3339 (Enter for no deadline; reuse a previously selected deadline)", "انقضای عضویت RFC3339 (خالی: بدون مهلت؛ مهلت قبلی را حفظ کنید)", false, func(v string) bool { _, e := protocol.ParseRegistrationExpiry(v); return e == nil })
	case 7:
		s.Config, err = g.ask("Existing Agent configuration path", "مسیر پیکربندی Agent موجود", false, absolute)
		s.ConfigSelected = true
	}
	if err != nil {
		return s, err
	}
	if err = s.validate(); err != nil {
		return s, err
	}
	// The selected mode describes all effects. No internal stage needs
	// repeated confirmation. This is the only guide effect commitment.
	confirm, err := g.ask("Continue with this selection (yes/no)", "با این انتخاب ادامه دهیم (بله/خیر یا yes/no)", false, func(v string) bool { return v == "yes" || v == "no" || v == "بله" || v == "خیر" || v == "" })
	if err != nil {
		return s, err
	}
	if confirm != "yes" && confirm != "بله" {
		return s, errConsoleBack
	}
	return s, nil
}

func guideAgentSetup(ctx context.Context, s agentSetupSelection, prompts io.Writer, lang string, pending bool) (agentSetupSelection, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return s, agentSetupError("terminal", "no controlling terminal; use explicit setup options")
	}
	defer tty.Close()
	if !isTerminal(tty) {
		return s, agentSetupError("terminal", "no controlling terminal; use explicit setup options")
	}
	g := agentSetupGuide{ctx: ctx, out: prompts, lang: lang, read: func(ctx context.Context, prompt string, secret bool) ([]byte, error) {
		return setupCredentialLine(ctx, tty, prompt, secret)
	}}
	roles := discoverOperatorLocalRoles("/run", "/etc/systemd/system", "/usr/lib/systemd/system")
	return g.selectSetup(s, pending, roles.agent.found)
}

// Preserve noninteractive -join, -config, profile and response paths.
// Only an omitted choice in a real terminal invokes the new guide.
func selectAgentSetup(ctx context.Context, s agentSetupSelection, prompts io.Writer, lang string, interactive bool) (agentSetupSelection, error) {
	if err := s.validate(); err != nil {
		return s, err
	}
	if s.hasAction() {
		return s, nil
	}
	_, err := os.Lstat(s.Config)
	if errors.Is(err, os.ErrNotExist) {
		if interactive && !s.ConfigSelected {
			return guideAgentSetup(ctx, s, prompts, lang, false)
		}
		return s, agentSetupError("configuration", "no selected Agent configuration; run the verified launcher interactively or select -join, -mode, -prepare-profile or an existing -config")
	}
	if err != nil {
		return s, err
	}
	if !s.ConfigSelected {
		pending, err := pendingAgentPreparation(s.Config)
		if err != nil {
			return s, err
		}
		if pending {
			if interactive {
				return guideAgentSetup(ctx, s, prompts, lang, true)
			}
			return s, agentSetupError("identity", "prepared identity awaits issuance; retry the original invitation or select -finish-profile or -finish-certificate")
		}
	}
	return s, nil
}
