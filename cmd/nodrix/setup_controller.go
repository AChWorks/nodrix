package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
	"golang.org/x/sys/unix"
)

// The host entry point owns only a fresh named installation. Native
// recovery, upgrade and manually configured deployments remain independent.
// Retain selections, not credentials, in the root-only installation intent.
type controllerHostSelection struct {
	Instance, Version, IP, ControllerURL, Listen, PanelListen, PanelURL string
	Certificate, Key, Owner, PasswordFile, DSNFile, PGSocket, PGPort    string
	ACMEDomain, ACMEEmail                                               string
	AcceptACMETerms                                                     bool
	SaveSSHCredentials, NoPackageInstall                                bool
	Binary                                                              artifact.Identity
}
type controllerHostIntent struct {
	Selection controllerHostSelection
	Epoch     string
}
type controllerHostResult struct {
	State             string                 `json:"state"`
	PanelState        string                 `json:"panel_state,omitempty"`
	Intent            string                 `json:"intent,omitempty"`
	OwnerPasswordFile string                 `json:"owner_password_file,omitempty"`
	Setup             *controllerSetupResult `json:"setup,omitempty"`
	Installation      *localInstallationRun  `json:"installation,omitempty"`
}
type controllerSetupInput struct {
	Plan          localControllerSetupPlan
	DSN, Password []byte
}

var setupInstanceName = regexp.MustCompile("^[a-z_][a-z0-9_-]*$")

func setupCommand(ctx context.Context, args []string, out, prompts io.Writer) error {
	if len(args) == 1 && args[0] == "command" {
		status := deployment.ReconcileOrdinaryCommand(ctx)
		writeOperatorCommand(out, &status)
		if status.State == "unconfirmed" {
			return setupError("operator_command", "PATH command remains unconfirmed; inspect the displayed reason and use the explicit installed executable")
		}
		return nil
	}

	if len(args) != 0 && args[0] == "agent" {
		return setupAgentCommand(ctx, args[1:], out, prompts)
	}
	if len(args) == 0 || args[0] != "controller" {
		return setupError("host_arguments", "use nodrix setup controller -help, nodrix setup agent -help or nodrix setup command")
	}
	f := flag.NewFlagSet("setup controller", flag.ContinueOnError)
	f.SetOutput(prompts)
	p := controllerHostSelection{}
	digest := f.String("sha256", "", "independently accepted SHA-256 of this executable")
	asJSON := f.Bool("json", false, "emit the complete structured installation receipt")
	f.StringVar(&p.Version, "version", "", "selected release version")
	f.StringVar(&p.Instance, "instance", "nodrix-controller", "dedicated local Controller instance")
	f.StringVar(&p.IP, "ip", "", "server IP used for initial dashboard HTTPS")
	f.StringVar(&p.ControllerURL, "controller-url", "", "canonical machine HTTPS endpoint (defaults to selected IP:7790)")
	f.StringVar(&p.Listen, "listen", ":7790", "machine HTTPS bind address")
	f.StringVar(&p.PanelListen, "panel-listen", "", "dashboard bind address (default :7788 for direct TLS)")
	f.StringVar(&p.PanelURL, "panel-url", "", "explicit dashboard HTTPS public URL")
	f.StringVar(&p.Certificate, "panel-cert", "", "existing dashboard certificate readable by service account")
	f.StringVar(&p.Key, "panel-key", "", "existing dashboard key readable by service account")
	f.StringVar(&p.ACMEDomain, "acme-domain", "", "automatic dashboard TLS domain (public HTTPS port 443)")
	f.StringVar(&p.ACMEEmail, "acme-email", "", "optional certificate authority contact")
	f.BoolVar(&p.AcceptACMETerms, "accept-acme-terms", false, "accept the certificate authority terms for automatic TLS")
	f.StringVar(&p.Owner, "owner", "owner", "initial dashboard owner name")
	f.StringVar(&p.PasswordFile, "password-file", "", "private initial password file; otherwise generate one in root-only setup directory")
	f.StringVar(&p.DSNFile, "dsn-file", "", "private existing dedicated PostgreSQL DSN; otherwise provision local PostgreSQL")
	f.StringVar(&p.PGSocket, "pg-socket", "/var/run/postgresql", "selected local PostgreSQL Unix socket directory")
	f.StringVar(&p.PGPort, "pg-port", "5432", "selected local PostgreSQL port")
	f.BoolVar(&p.SaveSSHCredentials, "save-ssh-credentials", false, "enable optional saved SSH credentials")
	f.BoolVar(&p.NoPackageInstall, "no-package-install", false, "use existing prerequisites only")
	if err := f.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if f.NArg() != 0 || os.Geteuid() != 0 || !protocol.ValidDigest(*digest) || p.Version == "" || !setupInstanceName.MatchString(p.Instance) || p.Instance == "root" || p.Instance == "postgres" {
		return setupError("host_arguments", "select a verified release and dedicated instance; fresh host setup requires a local administrator")
	}
	for _, path := range []string{p.PasswordFile, p.DSNFile, p.Certificate, p.Key, p.PGSocket} {
		if path != "" && !filepath.IsAbs(path) {
			return setupError("host_arguments", "select absolute local file and socket paths")
		}
	}
	if (p.Certificate == "") != (p.Key == "") {
		return setupError("host_arguments", "select both dashboard certificate and key")
	}
	if p.IP != "" {
		ip := net.ParseIP(p.IP)
		if ip == nil || ip.IsUnspecified() {
			return setupError("host_arguments", "select the actual server IP")
		}
		p.IP = ip.String()
	}
	if p.ControllerURL == "" {
		if p.IP == "" {
			return setupError("host_arguments", "select the server IP or canonical machine HTTPS URL")
		}
		_, port, e := net.SplitHostPort(p.Listen)
		if e != nil {
			return setupError("host_arguments", "select machine bind host and port")
		}
		p.ControllerURL = "https://" + net.JoinHostPort(p.IP, port)
	}
	u, e := url.Parse(p.ControllerURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return setupError("host_arguments", "select the canonical machine HTTPS endpoint")
	}
	if err := selectHostACME(&p); err != nil {
		return err
	}
	if p.IP == "" && p.PanelURL == "" {
		p.IP = net.ParseIP(u.Hostname()).String()
		if p.IP == "<nil>" {
			return setupError("host_arguments", "select initial dashboard IP or explicit HTTPS dashboard URL")
		}
	}
	if p.PanelURL != "" {
		panelURL, e := url.Parse(p.PanelURL)
		if e != nil || panelURL.Scheme != "https" || panelURL.Hostname() == "" || panelURL.User != nil || panelURL.RawQuery != "" || panelURL.Fragment != "" || (panelURL.Path != "" && panelURL.Path != "/") {
			return setupError("host_arguments", "select an HTTPS dashboard URL")
		}
		// A selected domain origin without a certificate uses an existing
		// trusted HTTPS ingress, even if the machine identity is an IP.
		if p.IP == "" && p.Certificate == "" && net.ParseIP(panelURL.Hostname()) != nil {
			p.IP = net.ParseIP(panelURL.Hostname()).String()
		}
	}
	if p.PanelListen == "" {
		p.PanelListen = ":7788"
		if p.PanelURL != "" && p.Certificate == "" && hostPanelInitialIP(p) == "" {
			p.PanelListen = "127.0.0.1:7788"
		}
	}
	for _, addr := range []string{p.Listen, p.PanelListen} {
		_, port, e := net.SplitHostPort(addr)
		n, pe := strconv.ParseUint(port, 10, 16)
		if e != nil || pe != nil || n == 0 {
			return setupError("host_arguments", "select nonzero native bind ports")
		}
	}
	if p.Certificate != "" && p.PanelURL == "" {
		_, port, _ := net.SplitHostPort(p.PanelListen)
		p.PanelURL = "https://" + net.JoinHostPort(p.IP, port)
	}
	// Check the actual kernel-selected executable and copy only the
	// independently accepted bytes, never an unverified network source.
	running := deployment.ObserveRunningProcess(ctx, os.Getpid())
	if running.State != "observed" || running.File == nil || running.File.SHA256 != *digest {
		return setupError("host_artifact", "running executable differs from independently accepted release digest")
	}
	p.Binary = running.File.Identity
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	result, err := setupControllerHost(ctx, p, exe, prompts)
	if *asJSON {
		return errors.Join(err, emitRecovery(out, result))
	}
	fmt.Fprintln(out, "Controller setup:", result.State)
	if result.Installation != nil {
		writeOperatorCommand(out, result.Installation.Command)
	}
	if result.Setup != nil && result.Setup.PanelURL != "" {
		fmt.Fprintln(out, "Dashboard:", result.Setup.PanelURL)
		fmt.Fprintln(out, "Dashboard readiness:", result.PanelState)
		if result.Setup.PanelCertificate != "" {
			fmt.Fprintln(out, "Selected public certificate:", result.Setup.PanelCertificate)
		}
	}
	if result.OwnerPasswordFile != "" {
		fmt.Fprintln(out, "Owner:", p.Owner)
		fmt.Fprintln(out, "Initial password file (local administrator only):", result.OwnerPasswordFile)
	}
	if result.Intent != "" {
		fmt.Fprintln(out, "Installation receipt:", result.Intent)
	}
	return err
}

// Select the existing native ACME mode before creating any installation
// state. TLS-ALPN-01 uses public port 443; other public HTTPS ports use
// the existing certificate or ingress path instead.
func selectHostACME(p *controllerHostSelection) error {
	if p.ACMEDomain == "" {
		if p.AcceptACMETerms || p.ACMEEmail != "" {
			return setupError("host_arguments", "select the automatic TLS domain")
		}
		return nil
	}
	domain := strings.TrimSpace(p.ACMEDomain)
	if domain != p.ACMEDomain || !p.AcceptACMETerms || p.Certificate != "" || p.Key != "" ||
		net.ParseIP(domain) != nil || strings.ContainsAny(domain, "/:@?#*[] ") {
		return setupError("host_arguments", "select a DNS hostname, accept CA terms and omit manual certificate paths for automatic TLS")
	}
	p.ACMEDomain = strings.ToLower(domain)
	if p.PanelURL == "" {
		p.PanelURL = "https://" + p.ACMEDomain
	}
	u, err := url.Parse(p.PanelURL)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), p.ACMEDomain) || (u.Port() != "" && u.Port() != "443") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return setupError("host_arguments", "automatic TLS requires the selected HTTPS domain on public port 443; use existing certificate or ingress for another public port")
	}
	if p.PanelListen == "" {
		p.PanelListen = ":443"
	}
	return nil
}

func hostPanelInitialIP(p controllerHostSelection) string {
	if p.Certificate != "" || p.ACMEDomain != "" {
		return ""
	}
	if p.PanelURL == "" {
		return p.IP
	}
	u, err := url.Parse(p.PanelURL)
	if err == nil && p.IP != "" && net.ParseIP(u.Hostname()) != nil && net.ParseIP(u.Hostname()).Equal(net.ParseIP(p.IP)) {
		return p.IP
	}
	return ""
}

func hostNative(ctx context.Context, stage, program string, args ...string) error {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "HOME=/root"}
	if err := cmd.Run(); err != nil {
		return diagnostic.Wrap("deployment.controller_setup."+stage, err)
	}
	return nil
}

func hostMissing(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return setupError("host_conflict", "selected installation path is occupied; use existing lifecycle or choose a fresh instance")
}

func setupIDs(account *user.User) (uint32, uint32, error) {
	uid, e := strconv.ParseUint(account.Uid, 10, 32)
	gid, g := strconv.ParseUint(account.Gid, 10, 32)
	if e != nil || g != nil || uid == 0 || gid == 0 {
		return 0, 0, setupError("host_account", "select an unprivileged dedicated native service account")
	}
	return uint32(uid), uint32(gid), nil
}

// Respect the host's actual unprivileged-port boundary without modifying
// any sysctl. The ordinary Linux default is a conservative fallback.
func hostUnprivilegedPortStart() uint64 {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start")
	if err == nil {
		if n, e := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 16); e == nil {
			return n
		}
	}
	return 1024
}

func hostNeedsBindCapability(firstUnprivileged uint64, listens ...string) bool {
	for _, listen := range listens {
		_, port, err := net.SplitHostPort(listen)
		n, parseErr := strconv.ParseUint(port, 10, 16)
		if err == nil && parseErr == nil && n > 0 && n < firstUnprivileged {
			return true
		}
	}
	return false
}

func hostSetupChild(ctx context.Context, exe, action string, account *user.User, input any, out any, prompts io.Writer) error {
	uid, gid, err := setupIDs(account)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return err
	}
	defer clear(raw)
	cmd := exec.CommandContext(ctx, exe, "deployment-local", action)
	cmd.Dir = "/"
	if err = deployment.BindApplicationCommandAccount(cmd, uid, gid); err != nil {
		return err
	}
	// The existing panel initializer binds the selected listener during
	// its preflight. Give only that exact preparation child the same
	// low-port capability as the selected native service, not root UID.
	if selection, ok := input.(controllerSetupInput); action == "-controller-setup-input" && ok &&
		hostNeedsBindCapability(hostUnprivilegedPortStart(), selection.Plan.Panel.Listen) {
		if cmd.SysProcAttr == nil {
			return setupError("host_account", "select an unprivileged setup child")
		}
		cmd.SysProcAttr.AmbientCaps = []uintptr{unix.CAP_NET_BIND_SERVICE}
	}
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "HOME=" + account.HomeDir, "USER=" + account.Username, "LOGNAME=" + account.Username}
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Stderr = prompts
	output, err := cmd.Output()
	if out != nil && len(output) > 0 {
		if e := decodeConfig(bytes.NewReader(output), out); e != nil {
			return errors.Join(err, diagnostic.Wrap("deployment.controller_setup.child_output", e))
		}
	}
	if err != nil {
		return diagnostic.Wrap("deployment.controller_setup.child", err)
	}
	return nil
}

func setupControllerHost(ctx context.Context, p controllerHostSelection, source string, prompts io.Writer) (out controllerHostResult, err error) {
	out.State = "not_prepared"
	state := filepath.Join("/var/lib", p.Instance)
	intentDir := state + "-setup"
	unit := p.Instance + ".service"
	unitPath := filepath.Join("/etc/systemd/system", unit)
	storePath := filepath.Join("/usr/local/libexec", p.Instance)
	if p.Instance == "nodrix-controller" {
		storePath = "/usr/local/libexec/nodrix"
	}
	if _, err = exec.LookPath("systemctl"); err != nil {
		return out, setupError("host_manager", "a running native systemd manager is required")
	}
	if _, err = exec.LookPath("busctl"); err != nil {
		return out, setupError("host_manager", "native systemd D-Bus client is required")
	}
	intentPath := filepath.Join(intentDir, "intent.json")
	out.Intent = intentPath
	if _, err = os.Lstat(intentDir); errors.Is(err, os.ErrNotExist) {
		if err = hostMissing(state); err != nil {
			return out, err
		}
		if err = hostMissing(unitPath); err != nil {
			return out, err
		}
		if _, e := user.Lookup(p.Instance); e == nil {
			return out, setupError("host_conflict", "selected native account already exists; use existing installation or choose a fresh instance")
		} else {
			var missing user.UnknownUserError
			if !errors.As(e, &missing) {
				return out, e
			}
		}
		// Refuse any already loaded/vendor unit, not only a file in /etc.
		check := exec.CommandContext(ctx, "systemctl", "--system", "show", "-p", "LoadState", "--value", "--", unit)
		value, e := check.Output()
		if e != nil || strings.TrimSpace(string(value)) != "not-found" {
			return out, setupError("host_conflict", "selected native service absence could not be established")
		}
		if err = deployment.TrustedInstallDirectory(filepath.Dir(intentDir)); err != nil {
			return out, err
		}
		initial := controllerHostIntent{Selection: p, Epoch: "controller-" + diagnostic.NewRequestID()}
		_, err = privatefs.Publish(ctx, intentDir, "deployment.controller_setup.intent", ".nodrix-setup-", func(root *os.Root, _ string) error {
			if e := privatefs.WriteFile(root, "intent.json", 0600, func(w io.Writer) error { return json.NewEncoder(w).Encode(initial) }); e != nil {
				return e
			}
			if p.PasswordFile != "" {
				return nil
			}
			var password [32]byte
			if _, e := rand.Read(password[:]); e != nil {
				return e
			}
			defer clear(password[:])
			return privatefs.WriteFile(root, "owner-password", 0600, func(w io.Writer) error {
				_, e := io.WriteString(w, base64.RawURLEncoding.EncodeToString(password[:]))
				return e
			})
		})
		if err != nil {
			return out, err
		}
	} else if err != nil {
		return out, err
	}
	if err = deployment.TrustedInstallDirectory(intentDir); err != nil {
		return out, err
	}
	if err = panelPrivateDir(intentDir, false); err != nil {
		return out, err
	}
	lock, err := os.Open(intentDir)
	if err != nil {
		return out, err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return out, setupError("host_busy", "another setup for this installation is active")
	}
	var intent controllerHostIntent
	if err = readSelectedConfig(intentPath, &intent); err != nil {
		return out, err
	}
	if intent.Selection != p || !protocol.ValidID(intent.Epoch) {
		return out, setupError("host_conflict", "retained setup selection differs; reuse original installation arguments or use native recovery/configuration")
	}
	out.State = "intent_retained"
	marker := "NODRIX installation " + intent.Epoch
	account, err := user.Lookup(p.Instance)
	if err != nil {
		var missing user.UnknownUserError
		if !errors.As(err, &missing) {
			return out, err
		}
		if err = hostNative(ctx, "host_account", "useradd", "--system", "--user-group", "--home-dir", state, "--no-create-home", "--shell", "/usr/sbin/nologin", "--comment", marker, "--", p.Instance); err != nil {
			return out, err
		}
		account, err = user.Lookup(p.Instance)
		if err != nil {
			return out, err
		}
	}
	uid, gid, err := setupIDs(account)
	if err != nil {
		return out, err
	}
	if account.Name != marker || account.HomeDir != state {
		return out, setupError("host_account", "existing account does not belong to retained installation")
	}
	if _, err = os.Lstat(state); errors.Is(err, os.ErrNotExist) {
		// Publish the private service-owned directory without an
		// intermediate root-owned directory or an unsafe recursive chown.
		_, err = privatefs.Publish(ctx, state, "deployment.controller_setup.state", ".nodrix-state-", func(root *os.Root, _ string) error {
			f, e := root.Open(".")
			if e != nil {
				return e
			}
			defer f.Close()
			return errors.Join(f.Chown(int(uid), int(gid)), f.Sync())
		})
		if err != nil {
			return out, err
		}
	} else if err != nil {
		return out, err
	}
	if err = privatefs.TrustedDirectory(state, uid); err != nil {
		return out, err
	}
	st, err := os.Lstat(state)
	if err != nil {
		return out, err
	}
	if st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Gid != gid {
		return out, setupError("host_state", "existing installation state is not private to the selected service account")
	}
	// The existing immutable version store is the only artifact owner.
	if err = os.MkdirAll(filepath.Dir(storePath), 0755); err != nil {
		return out, err
	}
	store, _, err := openOrCreateLocalStore(ctx, storePath)
	if err != nil {
		return out, err
	}
	installed, err := store.Install(ctx, p.Binary, source)
	if err != nil {
		return out, err
	}
	executable := installed.Path
	var dsn []byte
	if p.DSNFile != "" {
		dsn, err = readIdentityPrivate(p.DSNFile)
		if err != nil {
			return out, err
		}
	} else {
		postgres, e := user.Lookup("postgres")
		if e != nil {
			var missing user.UnknownUserError
			if !errors.As(e, &missing) || p.NoPackageInstall {
				return out, setupError("host_prerequisite", "selected local PostgreSQL administrator is unavailable")
			}
			// The native distro package manager provisions PostgreSQL only
			// when no local administrator exists. Never upgrade existing
			// clusters, rewrite pg_hba, or remove unrelated packages.
			if _, e = exec.LookPath("apt-get"); e != nil {
				return out, setupError("host_prerequisite", "install native PostgreSQL for this distribution or select an existing dedicated database")
			}
			fmt.Fprintln(prompts, "Installing native PostgreSQL prerequisites...")
			if e = hostNative(ctx, "host_packages", "apt-get", "update"); e != nil {
				return out, e
			}
			// Reuse the native preview parser. An automatic first-install
			// transaction may add missing dependencies, not silently
			// remove or upgrade a shared installed prerequisite.
			effects, _, e := nativeAPTSimulation(ctx, "apt-get", []string{"postgresql"})
			if e != nil {
				return out, e
			}
			for _, effect := range effects {
				if effect.Action == "Remv" || effect.Action == "Purg" || (effect.Action == "Inst" && effect.Previous != "" && effect.Previous != effect.Selected) {
					return out, setupError("host_packages", "native prerequisite installation would alter installed packages; review the native transaction or select an existing database")
				}
			}
			// Let a native transaction finish even if the setup caller
			// disconnects; its actual subsequent readback determines reuse.
			if e = ctx.Err(); e != nil {
				return out, e
			}
			cmd := exec.Command("apt-get", "install", "-y", "--no-remove", "--no-upgrade", "postgresql")
			cmd.Stdin = os.Stdin
			cmd.Stdout, cmd.Stderr = prompts, prompts
			if e = cmd.Run(); e != nil {
				return out, diagnostic.Wrap("deployment.controller_setup.host_packages", e)
			}

			postgres, e = user.Lookup("postgres")
			if e != nil {
				return out, e
			}
			if e = hostNative(ctx, "host_postgresql", "systemctl", "start", "postgresql.service"); e != nil {
				return out, e
			}
		}
		db := controller.LocalDatabaseSelection{Socket: p.PGSocket, Port: p.PGPort, Administrator: "postgres", Name: p.Instance, Role: p.Instance, Epoch: intent.Epoch}
		if err = hostSetupChild(ctx, executable, "-provision-local-database", postgres, db, nil, prompts); err != nil {
			return out, err
		}
		dsn = []byte(db.DSN(false))
	}
	defer clear(dsn)
	passwordPath := p.PasswordFile
	if passwordPath == "" {
		passwordPath = filepath.Join(intentDir, "owner-password")
	}
	out.OwnerPasswordFile = passwordPath
	password, err := readIdentityPrivate(passwordPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return out, err
	}
	// Retrying a configured installation need not retain an initial password.
	defer clear(password)
	plan := localControllerSetupPlan{Directory: state, Epoch: intent.Epoch, ControllerURL: p.ControllerURL, Listen: p.Listen, Socket: filepath.Join("/run", p.Instance, "api.sock"), Version: p.Version, AgentBinary: executable, AgentIdentity: p.Binary, Panel: controllerSetupPanel{Owner: p.Owner, InitialIP: hostPanelInitialIP(p), Listen: p.PanelListen, PublicURL: p.PanelURL, Certificate: p.Certificate, Key: p.Key, ACMEDomain: p.ACMEDomain, ACMEEmail: p.ACMEEmail, AcceptACMETerms: p.AcceptACMETerms, SaveSSHCredentials: p.SaveSSHCredentials}}
	var prepared controllerSetupResult
	err = hostSetupChild(ctx, executable, "-controller-setup-input", account, controllerSetupInput{Plan: plan, DSN: dsn, Password: password}, &prepared, prompts)
	out.Setup = &prepared
	if err != nil {
		return out, err
	}
	if prepared.State != "prepared" || prepared.Configuration != filepath.Join(state, "configuration", "controller.json") || prepared.PanelConfiguration != filepath.Join(state, "panel.json") || !exactArtifact(prepared.ConfigurationIdentity) {
		return out, setupError("host_preparation", "service account did not establish selected setup")
	}
	// Either selected native listener may require the bind capability,
	// whether it serves IP TLS, an existing certificate or ACME. Keep
	// ordinary unprivileged-port unit bytes unchanged.
	raw, err := native.ControllerBootstrapTemplate(p.Instance, storePath, uid, gid, hostNeedsBindCapability(hostUnprivilegedPortStart(), p.Listen, p.PanelListen))
	if err != nil {
		return out, err
	}
	binding := deployment.SystemdBinding{Role: deployment.ControllerRole, Unit: unit, Config: prepared.Configuration, UID: uid, GID: gid, Arguments: []string{"controller", "-config", prepared.Configuration, "-panel-config", prepared.PanelConfiguration}}
	nativeDir := filepath.Join(intentDir, "native")
	unitSource := filepath.Join(nativeDir, "unit.source")
	install := localLifecyclePlan{Store: storePath, Unit: &deployment.NativeUnitPlan{Fragment: deployment.UnitFragment{Role: deployment.ControllerRole, Path: unitPath, Identity: bundleIdentity(raw)}}, UnitSource: unitSource, Artifact: p.Binary, Source: executable, ExpectedConfiguration: prepared.ConfigurationIdentity, EnableOnBoot: true, Activation: &localDeploymentPlan{Operation: intent.Epoch, Binding: binding, Preparation: deployment.ApplicationPreparation{ReadinessTimeout: 30 * time.Second}}}
	installRaw, err := json.Marshal(install)
	if err != nil {
		return out, err
	}
	if _, err = os.Lstat(nativeDir); errors.Is(err, os.ErrNotExist) {
		_, err = privatefs.Publish(ctx, nativeDir, "deployment.controller_setup.native", ".nodrix-native-", func(root *os.Root, _ string) error {
			if e := privatefs.WriteFile(root, "unit.source", 0600, func(w io.Writer) error { _, e := w.Write(raw); return e }); e != nil {
				return e
			}
			return privatefs.WriteFile(root, "install.json", 0600, func(w io.Writer) error { _, e := w.Write(installRaw); return e })
		})
		if err != nil {
			return out, err
		}
	} else if err != nil {
		return out, err
	}
	prior, err := readIdentityPrivate(filepath.Join(nativeDir, "install.json"))
	if err != nil {
		return out, err
	}
	if !bytes.Equal(prior, installRaw) {
		return out, setupError("host_conflict", "retained native installation differs; inspect existing lifecycle")
	}
	result, err := runPreparedLocalInstallation(ctx, install, nil)
	out.Installation = &result
	out.State = result.State
	if err != nil {
		return out, err
	}
	// Controller mTLS readiness is independent of the optional panel.
	// The ordinary setup selected a panel: verify the actual listener
	// separately rather than calling a failed dashboard ready.
	var panelState struct {
		State string `json:"state"`
	}
	if err = hostSetupChild(ctx, executable, "-controller-setup-panel-probe", account, prepared.PanelConfiguration, &panelState, prompts); err != nil {
		out.State = "panel_unconfirmed"
		out.PanelState = "unconfirmed"
		return out, err
	}
	out.PanelState = panelState.State
	return out, nil
}

func runControllerSetupInput(ctx context.Context, in io.Reader, out io.Writer) error {
	var input controllerSetupInput
	if err := decodeConfig(in, &input); err != nil {
		return err
	}
	defer clear(input.DSN)
	defer clear(input.Password)
	if err := panelPrivateDir(input.Plan.Directory, false); err != nil {
		return err
	}
	// The account owns this unique temporary input directory only.
	// No secret travels in argv or in an externally readable plan.
	dir, err := os.MkdirTemp(input.Plan.Directory, ".setup-input-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	input.Plan.DSNFile = filepath.Join(dir, "dsn")
	input.Plan.Panel.PasswordFile = filepath.Join(dir, "password")
	if err = os.WriteFile(input.Plan.DSNFile, input.DSN, 0600); err != nil {
		return err
	}
	if err = os.WriteFile(input.Plan.Panel.PasswordFile, input.Password, 0600); err != nil {
		return err
	}
	result, err := prepareControllerSetup(ctx, input.Plan)
	return errors.Join(err, emitRecovery(out, result))
}

func runProvisionLocalDatabase(ctx context.Context, in io.Reader) error {
	var p controller.LocalDatabaseSelection
	if err := decodeConfig(in, &p); err != nil {
		return err
	}
	return controller.ProvisionLocalDatabase(ctx, p)
}

// Observe the actual locally selected dashboard, without sending an
// owner password, bypassing TLS validation or inferring public ingress.
func runControllerSetupPanelProbe(ctx context.Context, in io.Reader, out io.Writer) error {
	var path string
	if err := decodeConfig(in, &path); err != nil {
		return err
	}
	p, err := loadPanelConfig(path)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(p.Listen)
	if err != nil {
		return err
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	target := net.JoinHostPort(host, port)
	state := "local_listener_observed_public_ingress_unverified"
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: 5 * time.Second}
	if p.Cert == "" && p.ACMEDomain == "" {
		conn, e := dialer.DialContext(ctx, "tcp", target)
		if e != nil {
			return diagnostic.Wrap("deployment.controller_setup.panel_listener", e)
		}
		conn.Close()
	} else {
		// Explicit certificates use the selected trust material. Automatic
		// TLS uses normal system CA trust and the selected DNS identity.
		// A first handshake can initiate the operator-authorized issuance;
		// never report HTTPS ready from a TCP connection alone.
		var roots *x509.CertPool
		if p.Cert != "" {
			cert, e := os.ReadFile(p.Cert)
			if e != nil {
				return diagnostic.Wrap("deployment.controller_setup.panel_certificate", e)
			}
			roots = x509.NewCertPool()
			if !roots.AppendCertsFromPEM(cert) {
				return setupError("panel_probe", "selected dashboard public certificate is invalid")
			}
		}
		origin, e := p.origin()
		if e != nil {
			return e
		}
		if origin == nil {
			return setupError("panel_probe", "selected dashboard HTTPS origin is unavailable")
		}
		// Dial the local native bind, preserving the selected TLS name
		// and HTTP Host; no external network request or credential.
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, target)
		}}
		defer tr.CloseIdleConnections()
		timeout := 5 * time.Second
		if p.ACMEDomain != "" {
			timeout = 30 * time.Second
		}
		client := http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		// Browsers omit an explicit default port in the Host header.
		// Check that ordinary serialization, not merely our configured
		// spelling, when verifying the initial HTTPS endpoint.
		authority := origin.Host
		if aliases := panelOriginAuthorities(origin); len(aliases) == 2 && origin.Port() != "" {
			authority = aliases[1]
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, origin.Scheme+"://"+authority+"/login", nil)
		if e != nil {
			return e
		}
		resp, e := client.Do(req)
		if e != nil {
			if p.ACMEDomain != "" {
				return diagnostic.WithDetail("deployment.controller_setup.panel_https", "unavailable", "Automatic dashboard TLS is not yet verified; check the selected domain, public port 443 and certificate authority readiness, then retry the same installation or inspect the service.", e)
			}
			return diagnostic.Wrap("deployment.controller_setup.panel_https", e)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return setupError("panel_probe", "dashboard login endpoint did not report ready")
		}
		state = "local_https_verified"
	}
	return emitRecovery(out, map[string]string{"state": state})
}
