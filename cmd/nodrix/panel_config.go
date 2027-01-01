package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
	"github.com/alexedwards/argon2id"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/sys/unix"
)

// Panel configuration is local installation material, independent of Agent
// mTLS and of the database being restored. A new destination provisions its
// own human owner. The browser never receives this configuration or its hash.
type panelConfig struct {
	LinkRateSamples int64 `json:"link_rate_samples,omitempty"`
	FormBytes       int64 `json:"form_bytes,omitempty"`
	panelTimers

	AgentMirrorURL        string                       `json:"agent_mirror_url,omitempty"`
	SSHOnboardingProfiles string                       `json:"ssh_onboarding_profiles,omitempty"`
	SSHOnboardingCatalog  string                       `json:"ssh_onboarding_catalog,omitempty"`
	SSHCredentialKey      string                       `json:"ssh_credential_key,omitempty"`
	NativeRestore         controller.NativeDumpProfile `json:"native_restore,omitempty"`
	Psql                  string                       `json:"psql,omitempty"`
	TrustedIngress        []string                     `json:"trusted_ingress,omitempty"`
	LoginWorkers          int                          `json:"login_workers,omitempty"`

	Listen          string `json:"listen"`
	PublicURL       string `json:"public_url,omitempty"`
	State           string `json:"state"`
	Catalog         string `json:"catalog"`
	Owner           string `json:"owner"`
	PasswordHash    string `json:"password_hash"`
	SessionLifetime string `json:"session_lifetime,omitempty"`
	Cert            string `json:"cert,omitempty"`
	Key             string `json:"key,omitempty"`
	ACMEDomain      string `json:"acme_domain,omitempty"`
	ACMEEmail       string `json:"acme_email,omitempty"`
	AcceptACMETerms bool   `json:"accept_acme_terms,omitempty"`
}

func panelError(stage, detail string) error {
	return diagnostic.Known("panel."+stage, "configuration", errors.New(detail))
}

// Password files accept one trailing newline (including CRLF), as
// before. Use the same interpretation for setup verification/display.
func panelPasswordText(raw []byte) string {
	return strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
}

func panelToken() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (p panelConfig) lifetime() (time.Duration, error) {
	if p.SessionLifetime == "" {
		return 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(p.SessionLifetime)
	if err != nil || d <= 0 {
		return 0, panelError("session", "Select a positive session lifetime.")
	}
	return d, nil
}

func (p panelConfig) origin() (*url.URL, error) {
	if p.PublicURL == "" {
		return nil, nil
	}
	u, err := url.Parse(p.PublicURL)
	if err != nil || u == nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, panelError("endpoint", "Select an HTTP(S) origin without credentials, path, query or fragment.")
	}
	return u, nil
}

// The URL origin has one authority, with two equivalent serializations
// when the selected scheme's default port is present or omitted. Do not
// normalize arbitrary request URLs or infer any forwarded authority.
func panelOriginAuthorities(u *url.URL) []string {
	authorities := []string{u.Host}
	var defaultPort string
	switch u.Scheme {
	case "https":
		defaultPort = "443"
	case "http":
		defaultPort = "80"
	default:
		return authorities
	}
	if u.Port() == "" {
		authorities = append(authorities, net.JoinHostPort(u.Hostname(), defaultPort))
	} else if u.Port() == defaultPort {
		host := u.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		authorities = append(authorities, host)
	}
	return authorities
}

func panelLoopback(host string) bool {
	return strings.EqualFold(host, "localhost") || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
}

// Only the three positive, effective browser timer values are sent to
// the view. Never attach installation configuration to a panel page.
type panelTimers struct {
	OverviewRefreshMS   int64 `json:"overview_refresh_ms,omitempty"`
	ConnectionRefreshMS int64 `json:"connection_refresh_ms,omitempty"`
	ConnectionTimeoutMS int64 `json:"connection_timeout_ms,omitempty"`
}

func (t panelTimers) Effective() panelTimers {
	if t.OverviewRefreshMS == 0 {
		t.OverviewRefreshMS = 60000
	}
	if t.ConnectionRefreshMS == 0 {
		t.ConnectionRefreshMS = 30000
	}
	if t.ConnectionTimeoutMS == 0 {
		t.ConnectionTimeoutMS = 15000
	}
	return t
}

func (p panelConfig) formBytes() int64 {
	if p.FormBytes == 0 {
		return 10 << 20 // net/http ParseForm default
	}
	return p.FormBytes
}

func (p panelConfig) validate() error {
	if p.LinkRateSamples < 0 || p.LinkRateSamples == math.MaxInt64 {
		return panelError("link_rate_samples", "Select a receipt count with space for a lookahead row or the default.")
	}
	if p.FormBytes < 0 {
		return panelError("form_bytes", "Select a positive form size in bytes or the default.")
	}
	// Browser timers convert delays to signed 32-bit milliseconds. Avoid wraparound into a hot loop.
	for _, ms := range []int64{p.OverviewRefreshMS, p.ConnectionRefreshMS, p.ConnectionTimeoutMS} {
		if ms < 0 || ms > math.MaxInt32 {
			return panelError("refresh", "Select browser delays from 1 to 2147483647 milliseconds or the default.")
		}
	}

	host, port, err := net.SplitHostPort(p.Listen)
	if err != nil || port == "" {
		return panelError("listen", "Select a host and port, for example 127.0.0.1:7788.")
	}
	if !filepath.IsAbs(p.State) || !filepath.IsAbs(p.Catalog) || p.Owner == "" || p.PasswordHash == "" {
		return panelError("setup", "Select absolute private state/catalog directories and provision the owner locally.")
	}
	if err := releasepackaging.ValidateAgentMirrorURL(p.AgentMirrorURL); err != nil {
		return panelError("onboarding", err.Error())
	}
	for _, location := range []string{p.SSHOnboardingCatalog, p.SSHOnboardingProfiles, p.SSHCredentialKey} {
		if location != "" && !filepath.IsAbs(location) {
			return panelError("onboarding", "Select absolute local onboarding catalog, profile directory and credential key paths.")
		}
	}
	if _, _, _, err := argon2id.DecodeHash(p.PasswordHash); err != nil {
		return panelError("owner", "The locally provisioned owner password hash is invalid.")
	}
	if _, err := p.lifetime(); err != nil {
		return err
	}
	u, err := p.origin()
	if err != nil {
		return err
	}
	if (p.Cert == "") != (p.Key == "") || (p.Cert != "" && (!filepath.IsAbs(p.Cert) || !filepath.IsAbs(p.Key))) {
		return panelError("certificate", "Select both absolute certificate and key paths.")
	}
	if p.ACMEDomain != "" {
		if p.Cert != "" || !p.AcceptACMETerms || u == nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), p.ACMEDomain) || (u.Port() != "" && u.Port() != "443") {
			return panelError("acme", "For automatic TLS, select the HTTPS domain on public port 443, accept CA terms and omit manual certificate paths.")
		}
	}
	direct := p.Cert != "" || p.ACMEDomain != ""
	if p.LoginWorkers < 0 {
		return panelError("login", "Select a positive hash worker count or the default.")
	}
	for _, network := range p.TrustedIngress {
		if _, _, err := net.ParseCIDR(network); err != nil {
			return panelError("ingress", "Select trusted ingress source CIDR networks.")
		}
	}
	if !direct && u != nil && u.Scheme == "https" && !panelLoopback(host) && len(p.TrustedIngress) == 0 {
		return panelError("ingress", "For a remote HTTPS ingress, select its actual source networks; a same-host ingress can use the default loopback listener.")
	}

	if direct && u != nil && u.Scheme != "https" {
		return panelError("endpoint", "A direct TLS listener requires an HTTPS public origin.")
	}
	if !direct && !panelLoopback(host) && (u == nil || u.Scheme != "https") {
		return panelError("endpoint", "Use direct TLS or an explicitly selected HTTPS ingress for a non-loopback panel; loopback HTTP supports local/SSH access.")
	}
	if u != nil && u.Scheme == "http" && !panelLoopback(u.Hostname()) {
		return panelError("endpoint", "Use HTTPS for a remote browser endpoint.")
	}
	return nil
}

func loadPanelConfig(path string) (panelConfig, error) {
	return loadPanelConfigForUID(path, uint32(os.Geteuid()))
}

func loadPanelConfigForUID(path string, expectedUID uint32) (panelConfig, error) {
	var p panelConfig
	f, err := openConfigForUID(path, expectedUID)
	if err != nil {
		return p, diagnostic.Wrap("panel.read_config", err)
	}
	defer f.Close()
	return decodePanelConfig(f)
}

func decodePanelConfig(r io.Reader) (panelConfig, error) {
	var p panelConfig
	if err := decodeConfig(r, &p); err != nil {
		return p, diagnostic.Wrap("panel.read_config", err)
	}
	return p, p.validate()
}

func panelPrivateDir(path string, create bool) error {
	if create {
		if err := os.MkdirAll(path, 0700); err != nil {
			return diagnostic.Wrap("panel.directory", err)
		}
	}
	s, err := os.Lstat(path)
	if err != nil {
		return diagnostic.Wrap("panel.directory", err)
	}
	if !s.IsDir() || s.Mode().Perm()&0077 != 0 || s.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return panelError("directory", "Use a private directory owned by the panel service identity (mode 0700).")
	}
	return nil
}

// Check storage when explicitly provisioning, selecting or checking it.
// Panel startup only needs private state. Catalog operations reopen the
// configured path themselves, including after a mount becomes available.
func panelCatalogDir(path string, create bool) error {
	if create {
		if err := os.MkdirAll(path, 0700); err != nil {
			return diagnostic.Wrap("panel.catalog", err)
		}
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return diagnostic.Wrap("panel.catalog", err)
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil {
		return diagnostic.Wrap("panel.catalog", err)
	}
	if !info.IsDir() {
		return panelError("catalog", "Select an existing backup catalog directory.")
	}
	return nil
}

func writeNewPanelConfig(path string, p panelConfig) error {
	if !filepath.IsAbs(path) {
		return panelError("config", "Select an absolute panel configuration path.")
	}
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return diagnostic.Wrap("panel.config.parent", err)
	}
	defer parent.Close()
	directory, err := parent.Open(".")
	if err != nil {
		return diagnostic.Wrap("panel.config.parent", err)
	}
	defer directory.Close()
	tmp := ".nodrix-panel-" + diagnostic.NewRequestID() + ".partial"
	// Publish a complete, synced private file without replacing any
	// existing owner configuration, even across an interrupted setup.
	f, err := parent.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return diagnostic.Wrap("panel.config.create", err)
	}
	defer parent.Remove(tmp)
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err = enc.Encode(p); err != nil {
		return diagnostic.Wrap("panel.config.write", errors.Join(err, f.Close()))
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		return diagnostic.Wrap("panel.config.sync", err)
	}
	fd := int(directory.Fd())
	if err = unix.Renameat2(fd, tmp, fd, filepath.Base(path), unix.RENAME_NOREPLACE); err != nil {
		return diagnostic.Wrap("panel.config.publish", err)
	}
	return diagnostic.Wrap("panel.config.sync_parent", privatefs.SyncDirectory(parent, "."))
}

func panelTLS(p panelConfig) (*tls.Config, error) {
	if p.Cert != "" {
		get := func() (*tls.Certificate, error) {
			cert, err := os.ReadFile(p.Cert)
			if err != nil {
				return nil, diagnostic.Wrap("panel.tls.certificate", err)
			}
			key, err := os.ReadFile(p.Key)
			if err != nil {
				return nil, diagnostic.Wrap("panel.tls.certificate", err)
			}
			defer clear(key)
			c, err := certificates.ParsePair(cert, key)
			if err != nil {
				return nil, diagnostic.Wrap("panel.tls.certificate", err)
			}
			var names []string
			if u, _ := p.origin(); u != nil {
				names = append(names, u.Hostname())
			}
			if err = certificates.CheckIdentity(c, names, time.Now()); err != nil {
				if errors.Is(err, certificates.ErrNotCurrentlyValid) {
					return nil, panelError("tls.validity", "The selected certificate is not currently valid.")
				}
				return nil, diagnostic.Wrap("panel.tls.hostname", err)
			}
			return c, nil
		}
		if _, err := get(); err != nil {
			return nil, err
		}
		// Read the selected certificate pair on new handshakes, including a
		// replacement installed by an existing certificate-renewal service.
		return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return get() }}, nil
	}
	if p.ACMEDomain != "" {
		cache := filepath.Join(p.State, "acme")
		if err := panelPrivateDir(cache, true); err != nil {
			return nil, err
		}
		m := &autocert.Manager{Prompt: autocert.AcceptTOS, Cache: autocert.DirCache(cache), HostPolicy: autocert.HostWhitelist(p.ACMEDomain), Email: p.ACMEEmail}
		t := m.TLSConfig()
		t.MinVersion = tls.VersionTLS12
		// HTTP/1.1 and TLS-ALPN-01 are sufficient for this listener. Existing
		// ingresses can independently negotiate HTTP/2 with clients.
		t.NextProtos = []string{"http/1.1", "acme-tls/1"}
		return t, nil
	}
	return nil, nil
}

func panelListener(p panelConfig) (net.Listener, error) {
	t, err := panelTLS(p)
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", p.Listen)
	if err != nil {
		return nil, diagnostic.WithDetail("panel.listen", "unavailable", "Cannot bind the selected panel port; inspect existing listeners and select a free compatible port. Existing services were not changed.", err)
	}
	if t != nil {
		return tls.NewListener(l, t), nil
	}
	return l, nil
}

// Every option except the explicit command-specific ones below is a
// panel setting shared by initial provisioning and later configuration.
func panelOptionCommands(name string) []string {
	switch name {
	case "config":
		return []string{"init", "configure", "password", "check", "recovery"}
	case "initial-ip", "state":
		return []string{"init"}
	case "owner", "password-file":
		return []string{"password", "init"}
	case "controller-config":
		return []string{"recovery"}
	default:
		return []string{"configure", "init"}
	}
}

// Register only applicable options for help and parsing. A misplaced
// option stops parsing immediately, without consuming or echoing its value.
func parsePanelOptions(options *flag.FlagSet, args []string, out io.Writer) (map[string]bool, error) {
	parser := flag.NewFlagSet(options.Name(), flag.ContinueOnError)
	parser.SetOutput(io.Discard)
	help := flag.NewFlagSet(options.Name(), flag.ContinueOnError)
	help.SetOutput(out)
	var misplaced error
	options.VisitAll(func(opt *flag.Flag) {
		commands := panelOptionCommands(opt.Name)
		if slices.Contains(commands, args[0]) {
			parser.Var(opt.Value, opt.Name, opt.Usage)
			help.Var(opt.Value, opt.Name, opt.Usage)
			return
		}
		parser.BoolFunc(opt.Name, "", func(string) error {
			misplaced = panelError("command", "Use -"+opt.Name+" with panel "+strings.Join(commands, " or panel ")+".")
			return misplaced
		})
	})
	err := parser.Parse(args[1:])
	if misplaced != nil {
		return nil, misplaced
	}
	if errors.Is(err, flag.ErrHelp) {
		help.Usage()
		return nil, err
	}
	if err != nil || parser.NArg() != 0 {
		return nil, panelError("command", "Check the options and values with panel "+args[0]+" -help.")
	}
	selected := map[string]bool{}
	parser.Visit(func(v *flag.Flag) { selected[v.Name] = true })
	return selected, nil
}

func panelOwnerPassword(fileName string) (string, error) {
	if fileName == "" {
		return panelToken(), nil
	}
	file, err := openConfig(fileName)
	if err != nil {
		return "", diagnostic.Wrap("panel.password_file", err)
	}
	defer file.Close()
	raw, err := io.ReadAll(file)
	if err != nil {
		return "", diagnostic.Wrap("panel.password_file", err)
	}
	password := panelPasswordText(raw)
	if password == "" {
		return "", panelError("owner", "The selected password file is empty.")
	}
	return password, nil
}

func panelCommand(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || !slices.Contains(panelOptionCommands("config"), args[0]) {
		return panelError("command", "Use panel init, panel configure, panel password, panel check or panel recovery.")
	}
	f := flag.NewFlagSet("panel "+args[0], flag.ContinueOnError)
	path := f.String("config", "", "absolute local panel configuration")
	state := f.String("state", "", "private service-owned state directory")
	catalog := f.String("catalog", "", "private service-owned backup catalog")
	listen := f.String("listen", "127.0.0.1:7788", "panel listener")
	public := f.String("public-url", "", "external browser origin, including HTTPS ingress")
	owner := f.String("owner", "owner", "local owner login")
	passwordFile := f.String("password-file", "", "optional protected local password file; otherwise generate a random password")
	session := f.String("session-lifetime", "", "configurable lifetime, default 24h")
	initialIP := f.String("initial-ip", "", "prepare initial direct HTTPS for this server IP (init only)")
	cert := f.String("cert", "", "existing TLS certificate")
	key := f.String("key", "", "existing TLS private key")
	acme := f.String("acme-domain", "", "automatic certificate domain (TLS-ALPN-01, public 443)")
	email := f.String("acme-email", "", "optional CA contact")
	terms := f.Bool("accept-acme-terms", false, "accept ACME CA terms")
	target := f.String("controller-config", "", "optional independently selected destination configuration")
	ingress := f.String("trusted-ingress", "", "comma-separated trusted source CIDRs for a remote HTTPS ingress")
	loginWorkers := f.Int("login-workers", 0, "concurrent password verifications (default 2; excess waits rather than denying a login)")
	linkRateSamples := f.Int64("link-rate-samples", 0, "Recent link receipts for Overview and connection detail (default 25)")
	formBytes := f.Int64("form-bytes", 0, "URL-encoded form body bytes (default 10 MiB)")
	overviewRefresh := f.Int64("overview-refresh-ms", 0, "Overview refresh interval in milliseconds (default 60000)")
	connectionRefresh := f.Int64("connection-refresh-ms", 0, "connection refresh interval in milliseconds (default 30000)")
	connectionTimeout := f.Int64("connection-timeout-ms", 0, "connection refresh timeout in milliseconds (default 15000)")
	pgRestore := f.String("pg-restore", "", "locally trusted native pg_restore executable")
	psql := f.String("psql", "", "locally trusted native psql executable")
	dbService := f.String("db-service", "", "locally trusted native PostgreSQL service")
	dbServiceFile := f.String("db-service-file", "", "locally trusted native PostgreSQL service file")
	onboardingPlan := f.String("onboarding-plan", "", "prepare and select ordinary SSH onboarding from a protected local plan")
	sshCatalog := f.String("ssh-onboarding-catalog", "", "private local SSH onboarding bundle catalog")
	sshProfiles := f.String("ssh-onboarding-profiles", "", "private local reusable Agent installation profiles")
	sshKey := f.String("ssh-credential-key", "", "optional protected local saved SSH credential key file")
	mirror := f.String("agent-mirror-url", "", "optional HTTPS Agent release mirror base directory")

	selected, err := parsePanelOptions(f, args, out)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *path == "" {
		return panelError("command", "Select the panel configuration with -config.")
	}

	if selected["password-file"] && *passwordFile == "" {
		return panelError("password_file", "Select a password file path or omit -password-file to generate a new password.")
	}
	if selected["onboarding-plan"] && (*onboardingPlan == "" || selected["ssh-onboarding-catalog"] || selected["ssh-onboarding-profiles"]) {
		return panelError("onboarding", "Select one local onboarding plan during init/configure, or the independently prepared catalog and profile paths.")
	}
	ingressNetworks := func() []string {
		var out []string
		for _, x := range strings.Split(*ingress, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	applyBrowserOptions := func(p *panelConfig) {
		if selected["link-rate-samples"] {
			p.LinkRateSamples = *linkRateSamples
		}
		if selected["form-bytes"] {
			p.FormBytes = *formBytes
		}
		if selected["overview-refresh-ms"] {
			p.OverviewRefreshMS = *overviewRefresh
		}
		if selected["connection-refresh-ms"] {
			p.ConnectionRefreshMS = *connectionRefresh
		}
		if selected["connection-timeout-ms"] {
			p.ConnectionTimeoutMS = *connectionTimeout
		}
	}
	switch args[0] {
	case "init":
		password, err := panelOwnerPassword(*passwordFile)
		if err != nil {
			return err
		}
		hash, err := argon2id.CreateHash(password, argon2id.DefaultParams)
		if err != nil {
			return diagnostic.Wrap("panel.password_hash", err)
		}
		p := panelConfig{Listen: *listen, PublicURL: *public, State: *state, Catalog: *catalog, Owner: *owner, PasswordHash: hash, SessionLifetime: *session, Cert: *cert, Key: *key, ACMEDomain: *acme, ACMEEmail: *email, AcceptACMETerms: *terms, TrustedIngress: ingressNetworks(), LoginWorkers: *loginWorkers, NativeRestore: controller.NativeDumpProfile{Executable: *pgRestore, Service: *dbService, ServiceFile: *dbServiceFile}, Psql: *psql, SSHOnboardingCatalog: *sshCatalog, SSHOnboardingProfiles: *sshProfiles, SSHCredentialKey: *sshKey, AgentMirrorURL: *mirror}
		applyBrowserOptions(&p)
		var initialAddress string
		if selected["initial-ip"] {
			initialAddress, err = initialPanelEndpoint(&p, *initialIP, selected["listen"])
			if err != nil {
				return err
			}
		} else if err := p.validate(); err != nil {
			return err
		}
		if _, err := os.Lstat(*path); err == nil {
			return panelError("config", "The panel configuration already exists. Preserve it or select a new path.")
		} else if !errors.Is(err, os.ErrNotExist) {
			return diagnostic.Wrap("panel.config", err)
		}
		if err := panelPrivateDir(p.State, true); err != nil {
			return err
		}
		if err := panelCatalogDir(p.Catalog, true); err != nil {
			return err
		}
		var initialMaterial certificates.Metadata
		if initialAddress != "" {
			initialMaterial, err = prepareInitialPanelTLS(ctx, p.State, initialAddress)
			if err != nil {
				return err
			}
			p.Cert, p.Key = initialMaterial.CertificatePath, initialMaterial.KeyPath
		}
		l, err := panelListener(p)
		if err != nil {
			return err
		}
		l.Close()
		if *onboardingPlan != "" {
			if err = preparePanelOnboarding(ctx, &p, *onboardingPlan); err != nil {
				return err
			}
		}
		if err := writeNewPanelConfig(*path, p); err != nil {
			return err
		}
		fmt.Fprintln(out, "Panel configuration created. Keep it private. Owner:", p.Owner)
		if initialAddress != "" {
			fmt.Fprintln(out, "HTTPS access:", p.PublicURL)
			fmt.Fprintln(out, "Initial public certificate (retrieve through authenticated local/SSH access):", p.Cert)
			fmt.Fprintln(out, "Public certificate generation (canonical PEM SHA-256):", initialMaterial.Generation)
			fmt.Fprintln(out, "Establish trust in that exact certificate before signing in, or configure a publicly trusted certificate/domain.")
		}
		if *passwordFile == "" {
			fmt.Fprintln(out, "Generated owner password (shown once; keep it private):", password)
		}
		return nil
	case "configure", "password":
		previous, err := readConfigBytes(*path)
		if err != nil {
			return diagnostic.Wrap("panel.config.read", err)
		}
		p, err := decodePanelConfig(bytes.NewReader(previous))
		if err != nil {
			return err
		}
		initial := p

		var generated string
		if args[0] == "password" {
			password, err := panelOwnerPassword(*passwordFile)
			if err != nil {
				return err
			}
			if *passwordFile == "" {
				generated = password
			}
			p.PasswordHash, err = argon2id.CreateHash(password, argon2id.DefaultParams)
			if err != nil {
				return diagnostic.Wrap("panel.password_hash", err)
			}
			if selected["owner"] {
				p.Owner = *owner
			}
		} else {
			if selected["catalog"] {
				p.Catalog = *catalog
			}
			if selected["listen"] {
				p.Listen = *listen
			}
			if selected["public-url"] {
				p.PublicURL = *public
			}
			if selected["session-lifetime"] {
				p.SessionLifetime = *session
			}
			if selected["cert"] {
				p.Cert = *cert
			}
			if selected["key"] {
				p.Key = *key
			}
			if selected["acme-domain"] {
				p.ACMEDomain = *acme
			}
			if selected["acme-email"] {
				p.ACMEEmail = *email
			}
			if selected["accept-acme-terms"] {
				p.AcceptACMETerms = *terms
			}
			if selected["trusted-ingress"] {
				p.TrustedIngress = ingressNetworks()
			}
			applyBrowserOptions(&p)
			if selected["login-workers"] {
				p.LoginWorkers = *loginWorkers
			}
			if selected["pg-restore"] {
				p.NativeRestore.Executable = *pgRestore
			}
			if selected["psql"] {
				p.Psql = *psql
			}
			if selected["db-service"] {
				p.NativeRestore.Service = *dbService
			}
			if selected["db-service-file"] {
				p.NativeRestore.ServiceFile = *dbServiceFile
			}
			if selected["ssh-onboarding-catalog"] {
				p.SSHOnboardingCatalog = *sshCatalog
			}
			if selected["ssh-onboarding-profiles"] {
				p.SSHOnboardingProfiles = *sshProfiles
			}
			if selected["ssh-credential-key"] {
				p.SSHCredentialKey = *sshKey
			}
			if selected["agent-mirror-url"] {
				p.AgentMirrorURL = *mirror
			}
		}
		if err := p.validate(); err != nil {
			return err
		}
		if args[0] == "configure" {
			if selected["catalog"] {
				if err := panelCatalogDir(p.Catalog, false); err != nil {
					return err
				}
			}
			if _, err := panelTLS(p); err != nil {
				return err
			}
			if initial.Listen != p.Listen {
				l, err := panelListener(p)
				if err != nil {
					return err
				}
				l.Close()
			}
		}
		if *onboardingPlan != "" {
			if err = preparePanelOnboarding(ctx, &p, *onboardingPlan); err != nil {
				return err
			}
		}
		raw, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			return diagnostic.Wrap("panel.config.encode", err)
		}
		if args[0] == "configure" {
			old, err := json.MarshalIndent(initial, "", "  ")
			if err != nil {
				return diagnostic.Wrap("panel.config.encode", err)
			}
			if bytes.Equal(raw, old) {
				fmt.Fprintln(out, "Panel configuration unchanged.")
				return nil
			}
		}
		if err = replacePanelSettings(*path, previous, append(raw, '\n')); err != nil {
			return err
		}
		fmt.Fprintln(out, "Configuration saved. Restart only the selected panel/Controller explicitly to apply; current running settings were not changed.")
		if generated != "" {
			fmt.Fprintln(out, "Generated owner password (shown once; keep it private):", generated)
		}
		return nil
	case "check":
		p, err := loadPanelConfig(*path)
		if err != nil {
			return err
		}
		if err := panelPrivateDir(p.State, false); err != nil {
			return err
		}
		if err := panelCatalogDir(p.Catalog, false); err != nil {
			return err
		}
		l, err := panelListener(p)
		if err != nil {
			return err
		}
		l.Close()
		fmt.Fprintln(out, "Panel configuration, selected TLS material and listener bind checked. DNS, ingress and ACME issuance have not been tested.")
		return nil
	case "recovery":
		p, err := loadPanelConfig(*path)
		if err != nil {
			return err
		}
		if err := panelPrivateDir(p.State, false); err != nil {
			return err
		}
		h, err := newPanel(ctx, p, nil, *target)
		if err != nil {
			return err
		}
		l, err := panelListener(p)
		if err != nil {
			return err
		}
		defer l.Close()
		return serve(ctx, []running{{panelHTTPServer(h), l}}, nil)
	default:
		return panelError("command", "Use panel init, panel configure, panel password, panel check or panel recovery.")
	}
}

func panelHTTPServer(h http.Handler) *http.Server {
	// The header timeout protects connection establishment. Do not impose
	// an arbitrary body/download deadline on legitimate large backup files.
	return &http.Server{Handler: h, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute}
}
