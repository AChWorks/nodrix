package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Only a fresh installation may change the machine endpoint. Retained
// identity and explicitly supplied public URLs are never rewritten.
func preflightFreshControllerListeners(ctx context.Context, p *controllerHostSelection, c setupCredentials, derivedURL bool) error {
	for {
		err := preflightControllerListeners(ctx, *p)
		if c.read == nil || err == nil || diagnostic.Describe(err).Stage != "deployment.controller_setup.host_bind.machine" {
			return err
		}
		writeHumanCommandError(c.terminal, "Machine setup", err)
		for {
			raw, e := c.read(ctx, "Local machine HTTPS bind address ["+p.Listen+"] (/back to cancel): ", false)
			if e != nil {
				return e
			}
			bind := strings.TrimSpace(string(raw))
			if bind == "/back" || bind == "0" {
				return context.Canceled
			}
			if bind == "" {
				bind = p.Listen
			}
			port, ok := validSetupBind(bind)
			if !ok {
				fmt.Fprintln(c.terminal, "Select a local bind address with a TCP port from 1 to 65535.")
				continue
			}
			p.Listen = bind
			if derivedURL {
				p.ControllerURL = "https://" + net.JoinHostPort(p.IP, port)
			}
			break
		}
	}
}

func validSetupBind(bind string) (string, bool) {
	_, port, e := net.SplitHostPort(bind)
	n, pe := strconv.ParseUint(port, 10, 16)
	return port, e == nil && pe == nil && n != 0
}

func retryableDashboardSelection(err error) bool {
	stage, _, _ := strings.Cut(diagnostic.Describe(err).Stage, "/")
	switch stage {
	case "deployment.controller_setup.host_bind.dashboard", "deployment.controller_setup.host_certificate", "deployment.controller_setup.host_certificate_access":
		return true
	}
	return false
}

// A direct retry can use an existing numeric endpoint even when the failed
// dashboard method suppresses hostPanelInitialIP. Never resolve hostnames.
func retryControllerDirectIP(p controllerHostSelection) string {
	candidates := []string{hostPanelInitialIP(p), p.IP}
	for _, origin := range []string{p.PanelURL, p.ControllerURL} {
		if u, err := url.Parse(origin); err == nil {
			candidates = append(candidates, u.Hostname())
		}
	}
	for _, candidate := range candidates {
		if ip := net.ParseIP(candidate); ip != nil && !ip.IsUnspecified() {
			return candidate
		}
	}
	return ""
}

// Keep machine endpoint, retained identity, and all other setup options.
// Only reselect the affected browser endpoint/method. A full setup
// invocation is still responsible for checking effects and actual ownership.
func retryControllerDashboard(ctx context.Context, p controllerHostSelection, c setupCredentials) (controllerHostSelection, bool, error) {
	ask := func(prompt, fallback string) (string, error) {
		if fallback != "" {
			prompt += " [" + fallback + "]"
		}
		b, err := c.read(ctx, prompt+": ", false)
		if err != nil {
			return "", err
		}
		v := strings.TrimSpace(string(b))
		if v == "" {
			v = fallback
		}
		return v, nil
	}
	domain := p.ACMEDomain
	askBind := func(prompt, fallback string) (string, error) {
		bind, e := ask(prompt, fallback)
		if e != nil || bind == "/back" {
			return "", e
		}
		if _, ok := validSetupBind(bind); !ok {
			fmt.Fprintln(c.terminal, "Select a local bind address with a TCP port from 1 to 65535.")
			return "", nil
		}
		return bind, nil
	}
	previousHost, previousPort, _ := net.SplitHostPort(p.PanelListen)
	if previousPort == "" {
		previousPort = "7788"
	}
	ingress := p.DashboardIngress || p.PanelURL != "" && p.Certificate == "" && p.ACMEDomain == "" && hostPanelInitialIP(p) == ""
	publicPort := previousPort
	if u, e := url.Parse(p.PanelURL); e == nil && u.Hostname() != "" {
		publicPort = u.Port()
		if publicPort == "" {
			publicPort = "443"
		}
		if net.ParseIP(u.Hostname()) == nil || p.Certificate != "" || ingress {
			domain = u.Hostname()
		}
	}
	for {
		fmt.Fprintln(c.terminal, "\nChange dashboard selection (machine endpoint and valid setup state are retained):")
		fmt.Fprintln(c.terminal, "  1. Direct IP HTTPS (local certificate)")
		fmt.Fprintln(c.terminal, "  2. Automatic domain TLS (public TCP 443 must reach NODRIX)")
		fmt.Fprintln(c.terminal, "  3. Existing HTTPS ingress (same-host reverse proxy)")
		fmt.Fprintln(c.terminal, "  4. Existing certificate and private key")
		fmt.Fprintln(c.terminal, "  0. Cancel setup")
		method, err := ask("Select method", "")
		if err != nil {
			return p, false, err
		}
		if method == "0" || method == "/back" {
			return p, false, nil
		}
		if method != "1" && method != "2" && method != "3" && method != "4" {
			fmt.Fprintln(c.terminal, "Select one of the listed options.")
			continue
		}
		next := p
		next.Certificate, next.Key, next.ACMEDomain, next.ACMEEmail = "", "", "", ""
		next.AcceptACMETerms, next.PanelURL = false, ""
		next.DashboardIngress = false
		next.DashboardInitialIP = ""
		var name string
		if method == "1" {
			name = retryControllerDirectIP(p)
			if name == "" {
				fmt.Fprintln(c.terminal, "No selected dashboard IP is available; use an explicit native IP selection.")
				continue
			}
			if name != p.IP {
				next.DashboardInitialIP = name
			}
		} else if method == "2" {
			fallback := domain
			if !validSetupACMEDomain(fallback) {
				fallback = ""
			}
			for {
				name, err = ask("Dashboard domain (/back to choose another method)", fallback)
				if err != nil {
					return p, false, err
				}
				if name == "/back" || validSetupACMEDomain(name) {
					break
				}
				fmt.Fprintln(c.terminal, "Enter a DNS hostname like panel.example.org, or use /back for IP access.")
			}
			if name == "/back" {
				continue
			}
			bindDefault := p.PanelListen
			if bindDefault == "" {
				bindDefault = ":443"
			}
			bind, e := askBind("Local TLS bind address (public TCP 443 must reach it; /back to choose another method)", bindDefault)
			if e != nil {
				return p, false, e
			}
			if bind == "" {
				continue
			}
			terms, e := ask("Accept CA terms (https://letsencrypt.org/repository/) for public 443? (y/N)", "n")
			if e != nil {
				return p, false, e
			}
			if !strings.EqualFold(terms, "y") && !strings.EqualFold(terms, "yes") {
				continue
			}
			next.PanelListen = bind
			next.ACMEDomain, next.ACMEEmail, next.AcceptACMETerms = name, p.ACMEEmail, true
			if e = selectHostACME(&next); e != nil {
				writeHumanCommandError(c.terminal, "Automatic TLS", e)
				continue
			}
			return next, true, nil
		} else {
			name, err = ask("Dashboard hostname or IP (no scheme, port or path; /back to choose another method)", domain)
			if err != nil {
				return p, false, err
			}
			if name == "/back" {
				continue
			}
			if name == "" || (net.ParseIP(name) == nil && strings.ContainsAny(name, " /:@?#*[]")) {
				fmt.Fprintln(c.terminal, "Select a valid dashboard hostname or IP.")
				continue
			}
		}
		portDefault := previousPort
		if method == "3" && !ingress {
			portDefault = "443"
		} else if (method == "3") == ingress {
			portDefault = publicPort
		}
		port, e := ask("Public HTTPS port (/back to choose another method)", portDefault)
		if e != nil {
			return p, false, e
		}
		if port == "/back" {
			continue
		}
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 {
			fmt.Fprintln(c.terminal, "Select a TCP port from 1 to 65535.")
			continue
		}
		port = strconv.FormatUint(n, 10)
		next.PanelURL = "https://" + net.JoinHostPort(name, port)
		next.PanelListen = net.JoinHostPort(previousHost, port)
		split := p.PanelListen != "" && !ingress && previousPort != publicPort
		if method != "3" && (previousHost != "" || split) {
			if split {
				next.PanelListen = p.PanelListen
			}
			bind, e := askBind("Local TLS bind address (/back to choose another method)", next.PanelListen)
			if e != nil {
				return p, false, e
			}
			if bind == "" {
				continue
			}
			next.PanelListen = bind
		}
		if method == "3" {
			host, local := "127.0.0.1", "7788"
			if ingress && panelLoopback(previousHost) {
				host, local = previousHost, previousPort
			}
			backend, e := ask("Local HTTP ingress loopback address or port (/back to choose another method)", net.JoinHostPort(host, local))
			if e != nil {
				return p, false, e
			}
			if backend == "/back" {
				continue
			}
			if !strings.Contains(backend, ":") {
				backend = net.JoinHostPort(host, backend)
			}
			bindHost, _, _ := net.SplitHostPort(backend)
			if _, ok := validSetupBind(backend); !ok || !panelLoopback(bindHost) {
				fmt.Fprintln(c.terminal, "Select a loopback address with a TCP port from 1 to 65535.")
				continue
			}
			next.PanelListen = backend
			next.DashboardIngress = true
			fmt.Fprintln(c.terminal, "Configure your existing reverse proxy to forward to http://"+next.PanelListen+". NODRIX does not change it.")
		} else if method == "4" {
			cert, e := ask("Certificate (absolute path; /back to choose another method)", p.Certificate)
			if e != nil {
				return p, false, e
			}
			if cert == "/back" {
				continue
			}
			key, e := ask("Private key (absolute path; /back to choose another method)", p.Key)
			if e != nil {
				return p, false, e
			}
			if key == "/back" {
				continue
			}
			if !filepath.IsAbs(cert) || !filepath.IsAbs(key) {
				fmt.Fprintln(c.terminal, "Select absolute certificate and key paths.")
				continue
			}
			next.Certificate, next.Key = cert, key
			fmt.Fprintln(c.terminal, "Keep renewal configured with the certificate provider and grant the dedicated service read access to the renewed pair, not public key-file permissions.")
		}
		return next, true, nil
	}
}
