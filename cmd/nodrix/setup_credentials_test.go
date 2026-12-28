package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestControllerInitialCredentialSelectionAndIntent(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, owner, password string
		answers               []string
		ownerSet, fileSet     bool
		explicitFile          bool
		wantPrompts           []bool
	}{
		{"generated default", "owner", "", []string{"", ""}, false, false, false, []bool{false, true}},
		{"custom and mismatch", "My Operator", "fixture secret  ", []string{"My Operator", "wrong", "different", "fixture secret  ", "fixture secret  "}, false, false, false, []bool{false, true, true, true, true}},
		{"explicit owner", "selected", "fixture-secret", []string{"fixture-secret", "fixture-secret"}, true, false, false, []bool{true, true}},
		{"explicit file", "My Operator", "", []string{"My Operator"}, false, true, true, []bool{false}},
		{"noninteractive", "owner", "", nil, false, false, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var terminal bytes.Buffer
			c := setupCredentials{ownerSet: tc.ownerSet, fileSet: tc.fileSet, terminal: &terminal}
			p := controllerHostSelection{Owner: "owner", Instance: "nodrix-controller"}
			if tc.ownerSet {
				p.Owner = tc.owner
			}
			if tc.explicitFile {
				p.PasswordFile = filepath.Join(dir, "selected-password")
				if err := os.WriteFile(p.PasswordFile, []byte("explicit-fixture\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			n := 0
			if tc.answers != nil {
				c.read = func(_ context.Context, prompt string, secret bool) ([]byte, error) {
					if n >= len(tc.answers) || secret != tc.wantPrompts[n] {
						t.Fatalf("unexpected prompt %q (secret=%v)", prompt, secret)
					}
					raw := []byte(tc.answers[n])
					n++
					return raw, nil
				}
			}
			pw, err := c.initial(ctx, &p)
			if err != nil || p.Owner != tc.owner || string(pw) != tc.password || n != len(tc.answers) {
				t.Fatal("initial selection differs", err, p.Owner, n)
			}
			defer clear(pw)
			intent := controllerHostIntent{Selection: p, Epoch: "controller-fixture"}
			path := filepath.Join(dir, "intent")
			if err = publishControllerHostIntent(ctx, path, intent, pw); err != nil {
				t.Fatal(err)
			}
			var stored controllerHostIntent
			if err = readSelectedConfig(filepath.Join(path, "intent.json"), &stored); err != nil || stored != intent {
				t.Fatal("retained selection differs", err)
			}
			// A noninteractive retry may recover omitted credentials,
			// but explicit changed selections must remain conflicts.
			retry := controllerHostSelection{Instance: p.Instance, Owner: "owner"}
			setupCredentials{}.resume(&retry, stored.Selection)
			if retry != p {
				t.Fatal("retry did not recover omitted choices")
			}
			retry.Owner, retry.PasswordFile = "another-owner", "/explicit/other"
			setupCredentials{ownerSet: true, fileSet: true}.resume(&retry, stored.Selection)
			if retry.Owner != "another-owner" || retry.PasswordFile != "/explicit/other" {
				t.Fatal("explicit retry selection silently replaced")
			}
			passwordPath := filepath.Join(path, "owner-password")
			if tc.explicitFile {
				if _, e := os.Lstat(passwordPath); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("explicit file duplicated into setup state", e)
				}
				return
			}
			initial, err := readIdentityPrivate(passwordPath)
			if err != nil || len(initial) == 0 || (tc.password != "" && string(initial) != tc.password) {
				t.Fatal("retained password differs", err)
			}
			if st, err := os.Stat(passwordPath); err != nil || st.Mode().Perm() != 0600 {
				t.Fatal("password file is not private", err)
			}
			raw, err := os.ReadFile(filepath.Join(path, "intent.json"))
			if err != nil || bytes.Contains(raw, initial) {
				t.Fatal("plaintext password retained in setup intent", err)
			}
			if err = publishControllerHostIntent(ctx, path, intent, []byte("different")); !errors.Is(err, os.ErrExist) {
				t.Fatal("intent overwritten or unexpected conflict", err)
			}
			after, err := readIdentityPrivate(passwordPath)
			if err != nil || !bytes.Equal(initial, after) {
				t.Fatal("initial password reset on retry", err)
			}
			if strings.Contains(terminal.String(), string(initial)) {
				t.Fatal("password disclosed before successful setup")
			}
		})
	}
}

func TestControllerCredentialCancellationAndEmptyFile(t *testing.T) {
	ctx := context.Background()
	p := controllerHostSelection{Owner: "owner"}
	secret := []byte("fixture-secret")
	c := setupCredentials{ownerSet: true, terminal: io.Discard, read: func(_ context.Context, prompt string, _ bool) ([]byte, error) {
		if strings.HasPrefix(prompt, "Confirm") {
			return nil, context.Canceled
		}
		return secret, nil
	}}
	if pw, err := c.initial(ctx, &p); pw != nil || !errors.Is(err, context.Canceled) || !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatal("cancellation did not discard secret", err)
	}
	p.PasswordFile = filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(p.PasswordFile, []byte("\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (setupCredentials{}).initial(ctx, &p); err == nil {
		t.Fatal("empty selected initial password admitted")
	}
}

func TestControllerCredentialDisplayChecksCurrentHash(t *testing.T) {
	dir := t.TempDir()
	p := panelTestConfig(t, dir)
	conf := filepath.Join(dir, "panel.json")
	if err := writeNewPanelConfig(conf, p); err != nil {
		t.Fatal(err)
	}
	pwPath := filepath.Join(dir, "password")
	if err := os.WriteFile(pwPath, []byte(panelTestPassword+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result := controllerHostResult{State: "ready", Owner: p.Owner, OwnerPasswordFile: pwPath, Setup: &controllerSetupResult{PanelConfiguration: conf}, panelServiceUID: uint32(os.Geteuid())}
	var local bytes.Buffer
	if err := showSetupCredentials(&local, result); err != nil || !strings.Contains(local.String(), "Username: "+p.Owner+"\nPassword: "+panelTestPassword+"\n") {
		t.Fatal("current initial credential not available in private terminal", err)
	}
	receipt := bytes.Buffer{}
	if err := emitRecovery(&receipt, result); err != nil || bytes.Contains(receipt.Bytes(), []byte(panelTestPassword)) {
		t.Fatal("credential leaked into receipt", err)
	}
	local.Reset()
	result.State = "panel_unconfirmed"
	if err := showSetupCredentials(&local, result); err != nil || local.Len() != 0 {
		t.Fatal("unconfirmed setup disclosed credentials", err)
	}
	result.State = "ready"
	if err := showSetupCredentials(nil, result); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pwPath, []byte("stale-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := showSetupCredentials(&local, result); err != nil || strings.Contains(local.String(), "stale-fixture") || !strings.Contains(local.String(), "have changed") {
		t.Fatal("stale initial password disclosed", err)
	}
	local.Reset()
	if err := os.Remove(pwPath); err != nil {
		t.Fatal(err)
	}
	if err := showSetupCredentials(&local, result); err != nil || !strings.Contains(local.String(), "no longer exists") {
		t.Fatal("missing password not explained", err)
	}
}

func testCredentialPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal("PTY unavailable", err)
	}
	t.Cleanup(func() { master.Close() })
	if err = unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slave.Close() })
	return
}

func readCredentialPTY(t *testing.T, master *os.File, until string) []byte {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var out []byte
	fd := int(master.Fd())
	for time.Now().Before(deadline) {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 50)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			if until == "" {
				return out
			}
			continue
		}
		var buf [4096]byte
		n, err = unix.Read(fd, buf[:])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, buf[:n]...)
		if until != "" && bytes.Contains(out, []byte(until)) {
			return out
		}
	}
	t.Fatal("credential terminal prompt did not arrive")
	return nil
}

// The kernel's actual PTY line discipline, not a fake no-echo reader.
// Exercise cancellation while waiting and verify terminal restoration.
func TestControllerCredentialTerminalNoEchoAndRestore(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprint("canceled=", canceled), func(t *testing.T) {
			master, slave := testCredentialPTY(t)
			original, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			type answer struct {
				line []byte
				err  error
			}
			done := make(chan answer, 1)
			go func() { line, e := setupCredentialLine(ctx, slave, "Password: ", true); done <- answer{line, e} }()
			out := readCredentialPTY(t, master, "Password: ")
			mode, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if err != nil || mode.Lflag&(unix.ECHO|unix.ECHONL) != 0 {
				t.Fatal("echo not disabled", err)
			}
			if canceled {
				cancel()
			} else if _, err = master.Write([]byte("fixture-secret  \n")); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-done:
				defer clear(got.line)
				if canceled {
					if !errors.Is(got.err, context.Canceled) || got.line != nil {
						t.Fatal("cancellation failed", got.err)
					}
				} else if got.err != nil || string(got.line) != "fixture-secret  " {
					t.Fatal("password input changed", got.err)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("terminal reader did not finish")
			}
			out = append(out, readCredentialPTY(t, master, "")...)
			if bytes.Contains(out, []byte("fixture-secret")) {
				t.Fatal("password echoed")
			}
			restored, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if err != nil || *restored != *original {
				t.Fatal("terminal mode not restored", err)
			}
		})
	}
}

// The native host installer runs as root but the private panel config is
// written by its verified non-root account. Ordinary config reads must
// continue rejecting unexpected owners, symlinks and writable files.
func TestControllerCredentialDisplayServiceOwnedConfiguration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to reproduce a dedicated service-owned config")
	}
	dir := t.TempDir()
	p := panelTestConfig(t, dir)
	conf := filepath.Join(dir, "panel.json")
	if err := writeNewPanelConfig(conf, p); err != nil {
		t.Fatal(err)
	}
	const uid, gid = 65534, 65534
	if err := os.Chown(conf, uid, gid); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPanelConfig(conf); !errors.Is(err, errUnexpectedConfigOwner) {
		t.Fatal("ordinary read must reject another UID", err)
	}
	pw := filepath.Join(dir, "password")
	if err := os.WriteFile(pw, []byte(panelTestPassword), 0600); err != nil {
		t.Fatal(err)
	}
	result := controllerHostResult{State: "ready", Owner: p.Owner, OwnerPasswordFile: pw, Setup: &controllerSetupResult{PanelConfiguration: conf}, panelServiceUID: uid}
	var local bytes.Buffer
	if err := showSetupCredentials(&local, result); err != nil || !strings.Contains(local.String(), "Password: "+panelTestPassword+"\n") {
		t.Fatal("verified service-owned config was not usable", err)
	}
	local.Reset()
	result.panelServiceUID = uid - 1
	if err := showSetupCredentials(&local, result); !errors.Is(err, errUnexpectedConfigOwner) || local.Len() != 0 {
		t.Fatal("unexpected UID must not disclose", err)
	}
	result.panelServiceUID = uid
	if err := os.Chmod(conf, 0666); err != nil {
		t.Fatal(err)
	}
	if err := showSetupCredentials(&local, result); err == nil || local.Len() != 0 {
		t.Fatal("writable configuration must not disclose", err)
	}
	if err := os.Chmod(conf, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked-panel.json")
	if err := os.Symlink(conf, link); err != nil {
		t.Fatal(err)
	}
	result.Setup.PanelConfiguration = link
	if err := showSetupCredentials(&local, result); err == nil || local.Len() != 0 {
		t.Fatal("symlink must not disclose", err)
	}
}
