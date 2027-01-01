package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"golang.org/x/net/idna"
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
	DashboardIngress                                                    bool   `json:",omitempty"`
	DashboardInitialIP                                                  string `json:",omitempty"`
	SaveSSHCredentials, NoPackageInstall                                bool
	Binary                                                              artifact.Identity
}
type controllerHostIntent struct {
	Selection controllerHostSelection
	Epoch     string
}
type controllerHostResult struct {
	State             string                 `json:"state"`
	Owner             string                 `json:"owner,omitempty"`
	PanelState        string                 `json:"panel_state,omitempty"`
	Intent            string                 `json:"intent,omitempty"`
	OwnerPasswordFile string                 `json:"owner_password_file,omitempty"`
	Setup             *controllerSetupResult `json:"setup,omitempty"`
	Installation      *localInstallationRun  `json:"installation,omitempty"`
	panelServiceUID   uint32                 // verified setup account, never part of the public receipt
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
	parsed, err := parseControllerHostSelection(args[1:], prompts, os.Geteuid())
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	p, credentials := parsed.selection, parsed.credentials
	// Check the actual kernel-selected executable and copy only the
	// independently accepted bytes, never an unverified network source.
	running := deployment.ObserveRunningProcess(ctx, os.Getpid())
	if running.State != "observed" || running.File == nil || running.File.SHA256 != parsed.digest {
		return setupError("host_artifact", "running executable differs from independently accepted release digest")
	}
	p.Binary = running.File.Identity
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if !parsed.asJSON && !parsed.nonInteractive && operatorTerminal() {
		tty, e := os.OpenFile("/dev/tty", os.O_RDWR|unix.O_NONBLOCK, 0)
		if e == nil {
			defer tty.Close()
			if isTerminal(tty) {
				credentials.terminal = tty
				credentials.read = func(ctx context.Context, prompt string, secret bool) ([]byte, error) {
					return setupCredentialLine(ctx, tty, prompt, secret)
				}
			}
		}
		if credentials.terminal == nil {
			fmt.Fprintln(prompts, "No controlling terminal; using explicit or generated credentials and a protected password file.")
		}
	}
	result, err := runControllerDashboardSetup(ctx, &p, credentials, parsed.selectionSource, func(selection *controllerHostSelection, source controllerSelectionSource) (controllerHostResult, error) {
		return setupControllerHost(ctx, selection, exe, prompts, credentials, source)
	})
	if parsed.asJSON {
		return errors.Join(err, emitRecovery(out, result))
	}
	fmt.Fprintln(out, "Controller setup:", result.State)
	if result.Installation != nil {
		writeOperatorCommand(out, result.Installation.Command)
	}
	if result.Setup != nil && result.Setup.PanelURL != "" {
		fmt.Fprintln(out, "Dashboard:", result.Setup.PanelURL)
		fmt.Fprintln(out, "Dashboard readiness:", setupPanelReadiness(result.PanelState))
		if result.Setup.PanelCertificate != "" {
			fmt.Fprintln(out, "Selected public certificate:", result.Setup.PanelCertificate)
		}
	}
	if result.Owner != "" {
		fmt.Fprintln(out, "Owner:", strconv.Quote(result.Owner))
	}
	if result.OwnerPasswordFile != "" {
		fmt.Fprintln(out, "Initial password file (local administrator only):", result.OwnerPasswordFile)
	}
	if result.Intent != "" {
		if _, e := os.Lstat(result.Intent); e == nil {
			fmt.Fprintln(out, "Installation receipt:", result.Intent)
		}
	}
	if err == nil {
		if e := showSetupCredentials(credentials.terminal, result); e != nil {
			// An output/retrieval issue cannot turn a verified native
			// service into a failed activation or trigger replacement.
			fmt.Fprintln(prompts, "Initial credential display unconfirmed:", diagnostic.Describe(e).String())
			fmt.Fprintln(prompts, "Use the protected initial password file or your current dashboard credentials.")
		}
	}
	return err
}

// Parser provenance applies to the original input only, not guided retries.
// Each attempt and the retry menu share the same effective selection.
type controllerSelectionSource struct {
	command, omittedIP, panelListenSet, derivedControllerURL bool
}

func runControllerDashboardSetup(ctx context.Context, p *controllerHostSelection, credentials setupCredentials, source controllerSelectionSource, attempt func(*controllerHostSelection, controllerSelectionSource) (controllerHostResult, error)) (controllerHostResult, error) {
	result, err := attempt(p, source)
	for credentials.read != nil && retryableDashboardSelection(err) {
		writeHumanCommandError(credentials.terminal, "Dashboard setup", err)
		next, retry, choiceErr := retryControllerDashboard(ctx, *p, credentials)
		if choiceErr != nil {
			return result, choiceErr
		}
		if !retry {
			return result, context.Canceled
		}
		*p = next
		result, err = attempt(p, controllerSelectionSource{derivedControllerURL: source.derivedControllerURL})
	}
	return result, err
}

type parsedControllerHostSelection struct {
	selection       controllerHostSelection
	credentials     setupCredentials
	digest          string
	asJSON          bool
	nonInteractive  bool
	selectionSource controllerSelectionSource
}

// Parse and normalize the same arguments used by the host command before
// inspecting the executable or making installation changes.
func parseControllerHostSelection(args []string, prompts io.Writer, euid int) (parsedControllerHostSelection, error) {
	var parsed parsedControllerHostSelection
	f := flag.NewFlagSet("setup controller", flag.ContinueOnError)
	f.SetOutput(prompts)
	p := controllerHostSelection{}
	digest := f.String("sha256", "", "independently accepted SHA-256 of this executable")
	asJSON := f.Bool("json", false, "emit the complete structured installation receipt")
	nonInteractive := f.Bool("non-interactive", false, "use explicit or generated credentials without terminal prompts or password display")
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
	if err := f.Parse(args); err != nil {
		return parsed, err
	}
	parsed.selectionSource = controllerSelectionSource{command: true, omittedIP: true, panelListenSet: p.PanelListen != ""}
	f.Visit(func(v *flag.Flag) {
		if v.Name == "ip" {
			parsed.selectionSource.omittedIP = false
		}
	})
	if f.NArg() != 0 || euid != 0 || !protocol.ValidDigest(*digest) || p.Version == "" || !setupInstanceName.MatchString(p.Instance) || p.Instance == "root" || p.Instance == "postgres" {
		return parsed, setupError("host_arguments", "select a verified release and dedicated instance; fresh host setup requires a local administrator")
	}
	for _, path := range []string{p.PasswordFile, p.DSNFile, p.Certificate, p.Key, p.PGSocket} {
		if path != "" && !filepath.IsAbs(path) {
			return parsed, setupError("host_arguments", "select absolute local file and socket paths")
		}
	}
	if (p.Certificate == "") != (p.Key == "") {
		return parsed, setupError("host_arguments", "select both dashboard certificate and key")
	}
	if p.IP != "" {
		ip := net.ParseIP(p.IP)
		if ip == nil || ip.IsUnspecified() {
			return parsed, setupError("host_arguments", "select the actual server IP")
		}
		p.IP = ip.String()
	}
	if p.ControllerURL == "" {
		parsed.selectionSource.derivedControllerURL = true
		if p.IP == "" {
			return parsed, setupError("host_arguments", "select the server IP or canonical machine HTTPS URL")
		}
		_, port, e := net.SplitHostPort(p.Listen)
		if e != nil {
			return parsed, setupError("host_arguments", "select machine bind host and port")
		}
		p.ControllerURL = "https://" + net.JoinHostPort(p.IP, port)
	}
	u, e := url.Parse(p.ControllerURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return parsed, setupError("host_arguments", "select the canonical machine HTTPS endpoint")
	}
	if err := selectHostACME(&p); err != nil {
		return parsed, err
	}
	if p.IP == "" && p.PanelURL == "" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil {
			return parsed, setupError("host_arguments", "select initial dashboard IP or explicit HTTPS dashboard URL")
		}
		if parsed.selectionSource.omittedIP {
			p.IP = ip.String()
		} else if p.Certificate == "" {
			p.DashboardInitialIP = ip.String()
		}
	}
	if p.PanelURL != "" {
		panelURL, e := url.Parse(p.PanelURL)
		if e != nil || panelURL.Scheme != "https" || panelURL.Hostname() == "" || panelURL.User != nil || panelURL.RawQuery != "" || panelURL.Fragment != "" || (panelURL.Path != "" && panelURL.Path != "/") {
			return parsed, setupError("host_arguments", "select an HTTPS dashboard URL")
		}
		// A selected domain origin without a certificate uses an existing
		// trusted HTTPS ingress, even if the machine identity is an IP.
		if ip := net.ParseIP(panelURL.Hostname()); p.IP == "" && p.Certificate == "" && ip != nil {
			if parsed.selectionSource.omittedIP {
				p.IP = ip.String()
			} else {
				p.DashboardInitialIP = ip.String()
			}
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
			return parsed, setupError("host_arguments", "select nonzero native bind ports")
		}
	}
	if p.Certificate != "" && p.PanelURL == "" {
		_, port, _ := net.SplitHostPort(p.PanelListen)
		host := p.IP
		if host == "" {
			host = u.Hostname()
		}
		p.PanelURL = "https://" + net.JoinHostPort(host, port)
	}
	f.Visit(func(v *flag.Flag) {
		parsed.credentials.ownerSet = parsed.credentials.ownerSet || v.Name == "owner"
		parsed.credentials.fileSet = parsed.credentials.fileSet || v.Name == "password-file"
	})
	parsed.selection, parsed.digest = p, *digest
	parsed.asJSON, parsed.nonInteractive = *asJSON, *nonInteractive
	return parsed, nil
}

// Match autocert's dotted server names and IDNA lookup policy, including
// DNS length checks here so malformed names can be corrected before consent.
// The pre-download bootstrap checks the ASCII hostname syntax locally.
var setupACMEProfile = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true))

func setupACMEName(name string) string {
	ascii, err := setupACMEProfile.ToASCII(name)
	if err != nil || !strings.Contains(ascii, ".") || strings.HasSuffix(ascii, ".") || strings.Trim(ascii, "0123456789.") == "" {
		return ""
	}
	return ascii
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
	domain := setupACMEName(p.ACMEDomain)
	if domain == "" || !p.AcceptACMETerms || p.Certificate != "" || p.Key != "" {
		return setupError("host_arguments", "select a DNS hostname, accept CA terms and omit manual certificate paths for automatic TLS")
	}
	// Match the browser's ASCII Host and the ACME server name. Compare
	// both normalized names before replacing any explicit URL authority.
	origin := "https://" + domain
	if p.PanelURL != "" {
		u, err := url.Parse(p.PanelURL)
		if err != nil || u.Scheme != "https" || setupACMEName(u.Hostname()) != domain || (u.Port() != "" && u.Port() != "443") ||
			u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return setupError("host_arguments", "automatic TLS requires the selected HTTPS domain on public port 443; use existing certificate or ingress for another public port")
		}
		if u.Port() == "443" {
			origin += ":443"
		}
		origin += u.Path
	}
	p.ACMEDomain, p.PanelURL = domain, origin
	if p.PanelListen == "" {
		p.PanelListen = ":443"
	}
	return nil
}

func hostPanelInitialIP(p controllerHostSelection) string {
	if p.Certificate != "" || p.ACMEDomain != "" || p.DashboardIngress {
		return ""
	}
	if p.DashboardInitialIP != "" {
		return p.DashboardInitialIP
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

func hostControllerSetupPanel(p controllerHostSelection) controllerSetupPanel {
	return controllerSetupPanel{Owner: p.Owner, InitialIP: hostPanelInitialIP(p), Listen: p.PanelListen, PublicURL: p.PanelURL, Certificate: p.Certificate, Key: p.Key, ACMEDomain: p.ACMEDomain, ACMEEmail: p.ACMEEmail, AcceptACMETerms: p.AcceptACMETerms, SaveSSHCredentials: p.SaveSSHCredentials}
}

// Reconcile command-line replay, not an explicit guided method transition.
func resumeControllerDashboardSelection(p *controllerHostSelection, retained controllerHostSelection, source controllerSelectionSource) {
	if !source.command {
		return
	}
	initialIP := hostPanelInitialIP(*p)
	if source.omittedIP {
		candidate := *p
		candidate.IP = retained.IP
		if sameControllerNonPanelSelection(retained, candidate) {
			p.IP = retained.IP
		}
	}
	if !sameControllerNonPanelSelection(retained, *p) {
		return
	}
	sameOrigin := sameControllerDashboardOrigin(p.PanelURL, retained.PanelURL)
	sameMethod := p.Certificate == "" && p.Key == "" && p.ACMEDomain == ""
	if sameOrigin && sameMethod && retained.DashboardIngress && !source.panelListenSet &&
		p.PanelListen == ":7788" && retained.PanelListen == "127.0.0.1:7788" {
		p.PanelListen = retained.PanelListen
	}
	host, _, err := net.SplitHostPort(p.PanelListen)
	if retained.DashboardIngress && sameMethod && sameOrigin &&
		(p.PanelListen == retained.PanelListen || err == nil && panelLoopback(host)) {
		p.DashboardIngress = true
		p.DashboardInitialIP = ""
		return
	}
	if sameOrigin && sameMethod && retained.DashboardInitialIP != "" {
		p.DashboardInitialIP = retained.DashboardInitialIP
	} else if source.omittedIP && initialIP != "" && hostPanelInitialIP(*p) != initialIP {
		// The browser IP inferred by the parser is independent of the
		// retained machine IP; retain the selected native TLS choice.
		p.DashboardInitialIP = initialIP
	}
}

func sameControllerDashboardOrigin(a, b string) bool {
	x, e := url.Parse(a)
	y, f := url.Parse(b)
	if e != nil || f != nil || x.Scheme != "https" || y.Scheme != "https" || x.Hostname() == "" || y.Hostname() == "" {
		return false
	}
	xport, yport := x.Port(), y.Port()
	if xport == "" {
		xport = "443"
	}
	if yport == "" {
		yport = "443"
	}
	xip, yip := net.ParseIP(x.Hostname()), net.ParseIP(y.Hostname())
	return xport == yport && (strings.EqualFold(x.Hostname(), y.Hostname()) || xip != nil && yip != nil && xip.Equal(yip))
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
	if action == "-controller-setup-panel-probe" && os.Getenv(setupReadinessEnv) != "" {
		d, e := setupReadinessTimeout()
		if e != nil {
			return e
		}
		cmd.Env = append(cmd.Env, setupReadinessEnv+"="+d.String())
	}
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

const setupReadinessEnv = "NODRIX_SETUP_READINESS_TIMEOUT"

// Reuse the native deployment readiness budget for both host launchers.
func setupReadinessTimeout() (time.Duration, error) {
	raw := os.Getenv(setupReadinessEnv)
	if raw == "" {
		return 30 * time.Second, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, errors.New("NODRIX_SETUP_READINESS_TIMEOUT must be a positive duration")
	}
	return d, nil
}

func setupControllerHost(ctx context.Context, p *controllerHostSelection, source string, prompts io.Writer, credentials setupCredentials, selectionSource controllerSelectionSource) (out controllerHostResult, err error) {
	out.State = "not_prepared"
	readiness, err := setupReadinessTimeout()
	if err != nil {
		return out, err
	}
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
		if err = preflightFreshControllerListeners(ctx, p, credentials, selectionSource.derivedControllerURL); err != nil {
			return out, err
		}
		if err = preflightControllerPrerequisites(*p); err != nil {
			return out, err
		}
		password, e := credentials.initial(ctx, p)
		if e != nil {
			return out, e
		}
		initial := controllerHostIntent{Selection: *p, Epoch: "controller-" + diagnostic.NewRequestID()}
		err = publishControllerHostIntent(ctx, intentDir, initial, password)
		clear(password)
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
	unpublished, err := prepareRetainedControllerSelection(ctx, p, &intent, intentPath, state, credentials, selectionSource, prompts, func() (bool, error) {
		return controllerSetupUnpublished(ctx, intentDir, unit, unitPath)
	})
	if err != nil {
		return out, err
	}
	out.State = "intent_retained"
	out.Owner = p.Owner
	if out.Owner == "" {
		out.Owner = "owner"
	}
	fmt.Fprintln(prompts, "Preparing the dedicated Controller account and state...")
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
	if unpublished && p.Certificate != "" {
		if err = hostSetupChild(ctx, executable, "-controller-setup-certificate-check", account, selectedHostPanelCertificate(*p), nil, prompts); err != nil {
			return out, diagnostic.WithDetail("deployment.controller_setup.host_certificate_access", "configuration", "The dedicated Controller service account cannot use the selected dashboard certificate/key. Check directory traversal and read access, certificate/key match, validity and hostname; preserve private key access for only the intended service.", err)
		}
	}
	fmt.Fprintln(prompts, "Verified executable installed. Preparing the selected database...")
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
	if errors.Is(err, os.ErrNotExist) {
		out.OwnerPasswordFile = ""
		if _, e := os.Lstat(filepath.Join(state, "panel.json")); errors.Is(e, os.ErrNotExist) {
			return out, setupError("initial_password", "retained initial password file is missing before panel preparation; restore the private file or use native recovery")
		} else if e != nil {
			return out, e
		}
	} else if err != nil {
		return out, err
	}
	// Retrying a configured installation need not retain an initial password.
	defer clear(password)
	plan := localControllerSetupPlan{Directory: state, Epoch: intent.Epoch, ControllerURL: p.ControllerURL, Listen: p.Listen, Socket: filepath.Join("/run", p.Instance, "api.sock"), Version: p.Version, AgentBinary: executable, AgentIdentity: p.Binary, Panel: hostControllerSetupPanel(*p)}
	fmt.Fprintln(prompts, "Preparing Controller identity, configuration and dashboard...")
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
	install := localLifecyclePlan{Store: storePath, Unit: &deployment.NativeUnitPlan{Fragment: deployment.UnitFragment{Role: deployment.ControllerRole, Path: unitPath, Identity: bundleIdentity(raw)}}, UnitSource: unitSource, Artifact: p.Binary, Source: executable, ExpectedConfiguration: prepared.ConfigurationIdentity, EnableOnBoot: true, Activation: &localDeploymentPlan{Operation: intent.Epoch, Binding: binding, Preparation: deployment.ApplicationPreparation{ReadinessTimeout: readiness}}}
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
	fmt.Fprintln(prompts, "Installing and activating the native Controller service...")
	result, err := runPreparedLocalInstallation(ctx, install, nil)
	out.Installation = &result
	out.State = result.State
	if err != nil {
		return out, err
	}
	// Controller mTLS readiness is independent of the optional panel.
	// The ordinary setup selected a panel: verify the actual listener
	// separately rather than calling a failed dashboard ready.
	fmt.Fprintln(prompts, "Checking the selected dashboard endpoint...")
	var panelState struct {
		State string `json:"state"`
	}
	if err = hostSetupChild(ctx, executable, "-controller-setup-panel-probe", account, prepared.PanelConfiguration, &panelState, prompts); err != nil {
		out.State = "panel_unconfirmed"
		out.PanelState = "unconfirmed"
		return out, err
	}
	out.PanelState = panelState.State
	out.panelServiceUID = uid
	if p.Instance == "nodrix-controller" {
		if e := installUpdateService(ctx); e != nil {
			fmt.Fprintln(prompts, "Controller ready. Local updates need attention. Run nodrix update -enable to retry.", diagnostic.Describe(e).String())
		}
	}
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

// A native local backend check is independent of the selected public
// endpoint. In particular, never infer public TLS from a local TCP or HTTP
// response and never send owner credentials to the probe.
func setupPanelReadiness(state string) string {
	switch state {
	case "local_https_verified":
		return "Local HTTPS login endpoint verified; external reachability not tested."
	case "local_backend_verified_public_ingress_unverified":
		return "Local dashboard backend verified; existing public HTTPS ingress not verified."
	case "local_listener_observed_public_ingress_unverified":
		return "Local listener observed; dashboard and public HTTPS ingress not verified."
	case "unconfirmed":
		return "Unconfirmed; inspect the reported failure before sign-in."
	default:
		return state
	}
}

func runControllerSetupPanelProbe(ctx context.Context, in io.Reader, out io.Writer) error {
	var path string
	if err := decodeConfig(in, &path); err != nil {
		return err
	}
	p, err := loadPanelConfig(path)
	if err != nil {
		return err
	}
	state, err := probeSetupPanel(ctx, p)
	if err != nil {
		return err
	}
	return emitRecovery(out, map[string]string{"state": state})
}

func probeSetupPanel(ctx context.Context, p panelConfig) (string, error) {
	host, port, err := net.SplitHostPort(p.Listen)
	if err != nil {
		return "", err
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	target := net.JoinHostPort(host, port)
	readiness, err := setupReadinessTimeout()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, readiness)
	defer cancel()
	attempt := 5 * time.Second
	if os.Getenv(setupReadinessEnv) != "" {
		attempt = readiness
	}
	dialer := net.Dialer{Timeout: attempt}
	direct := p.Cert != "" || p.ACMEDomain != ""
	origin, err := p.origin()
	if err != nil {
		return "", err
	}
	// A manually configured remote ingress can have an independent
	// source-network contract. Do not invent an authorized ingress
	// source or impose a new mandatory request from this host.
	if !direct && !panelLoopback(host) {
		conn, e := dialer.DialContext(ctx, "tcp", target)
		if e != nil {
			return "", diagnostic.Wrap("deployment.controller_setup.panel_listener", e)
		}
		conn.Close()
		return "local_listener_observed_public_ingress_unverified", nil
	}
	if origin == nil {
		if direct {
			return "", setupError("panel_probe", "selected dashboard origin is unavailable")
		}
		// The existing local-only panel configuration permits a
		// loopback HTTP listener without a declared public origin.
		origin = &url.URL{Scheme: "http", Host: target}
	}
	// Explicit certificates use the selected trust material. Automatic
	// TLS uses normal system CA trust and the selected DNS identity.
	var roots *x509.CertPool
	if p.Cert != "" {
		cert, e := os.ReadFile(p.Cert)
		if e != nil {
			return "", diagnostic.Wrap("deployment.controller_setup.panel_certificate", e)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(cert) {
			return "", setupError("panel_probe", "selected dashboard public certificate is invalid")
		}
	}
	// Dial only the actual local bind, preserving the selected TLS
	// name and public HTTP Host. A same-host reverse proxy uses the
	// existing loopback/X-Forwarded-Proto contract.
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, target)
	}}
	defer tr.CloseIdleConnections()
	timeout := attempt
	if p.ACMEDomain != "" {
		timeout = readiness
	}
	client := http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Browsers omit an explicit default port in the Host header.
	authority := origin.Host
	if aliases := panelOriginAuthorities(origin); len(aliases) == 2 && origin.Port() != "" {
		authority = aliases[1]
	}
	scheme := "http"
	stage := "deployment.controller_setup.panel_backend"
	state := "local_backend_verified_public_ingress_unverified"
	if direct {
		scheme = origin.Scheme
		stage = "deployment.controller_setup.panel_https"
		state = "local_https_verified"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+authority+"/login", nil)
	if err != nil {
		return "", err
	}
	if !direct && origin.Scheme == "https" {
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	resp, err := client.Do(req)
	if err != nil {
		if p.ACMEDomain != "" {
			return "", diagnostic.WithDetail(stage, "unavailable", "Automatic dashboard TLS is not yet verified; check the selected domain, public port 443 and certificate authority readiness, then retry the same installation or inspect the service.", err)
		}
		return "", diagnostic.Wrap(stage, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", diagnostic.WithDetail(stage, "unavailable", fmt.Sprintf("Dashboard login endpoint returned HTTP %d; inspect the selected native listener and configuration.", resp.StatusCode), errors.New("dashboard login endpoint not ready"))
	}
	return state, nil
}
