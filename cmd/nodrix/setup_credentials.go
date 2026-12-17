package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode"
	"unicode/utf8"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/alexedwards/argon2id"
	"golang.org/x/sys/unix"
)

// Setup choices are separate from the durable selection. Only the
// protected existing password-file contract ever carries plaintext.
type setupCredentials struct {
	ownerSet, fileSet bool
	read              func(context.Context, string, bool) ([]byte, error)
	terminal          io.Writer
}

func (c setupCredentials) initial(ctx context.Context, p *controllerHostSelection) ([]byte, error) {
	if c.read != nil && !c.ownerSet {
		raw, err := c.read(ctx, "Dashboard username [owner]: ", false)
		if err != nil {
			return nil, err
		}
		if len(raw) != 0 {
			p.Owner = string(raw)
		}
	}
	if p.PasswordFile != "" {
		raw, err := readIdentityPrivate(p.PasswordFile)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		if panelPasswordText(raw) == "" {
			return nil, setupError("initial_password", "the selected initial password file is empty")
		}
		return nil, nil
	}
	if c.read == nil || c.fileSet {
		return nil, nil
	}
	for {
		pw, err := c.read(ctx, "Dashboard password (Enter to generate): ", true)
		if err != nil {
			clear(pw)
			return nil, err
		}
		if len(pw) == 0 {
			return nil, nil
		}
		confirm, err := c.read(ctx, "Confirm password: ", true)
		same := bytes.Equal(pw, confirm)
		clear(confirm)
		if err != nil {
			clear(pw)
			return nil, err
		}
		if same {
			return pw, nil
		}
		clear(pw)
		fmt.Fprintln(c.terminal, "Passwords differ. Please enter the password again.")
	}
}

// Omitted credentials mean reuse the retained selection, not start a
// new credential transaction. An explicitly changed option still goes
// through the existing full intent comparison before native effects.
func (c setupCredentials) resume(p *controllerHostSelection, retained controllerHostSelection) {
	if !c.ownerSet {
		p.Owner = retained.Owner
	}
	if !c.fileSet {
		p.PasswordFile = retained.PasswordFile
	}
}

func publishControllerHostIntent(ctx context.Context, dir string, intent controllerHostIntent, password []byte) error {
	_, err := privatefs.Publish(ctx, dir, "deployment.controller_setup.intent", ".nodrix-setup-", func(root *os.Root, _ string) error {
		if e := privatefs.WriteFile(root, "intent.json", 0600, func(w io.Writer) error {
			return json.NewEncoder(w).Encode(intent)
		}); e != nil {
			return e
		}
		if intent.Selection.PasswordFile != "" {
			return nil
		}
		// Custom interactive and generated passwords use the exact same
		// retained member. No scratch filename enters the setup intent.
		if len(password) == 0 {
			var random [32]byte
			if _, e := rand.Read(random[:]); e != nil {
				return e
			}
			defer clear(random[:])
			generated := make([]byte, base64.RawURLEncoding.EncodedLen(len(random)))
			base64.RawURLEncoding.Encode(generated, random[:])
			defer clear(generated)
			password = generated
		}
		return privatefs.WriteFile(root, "owner-password", 0600, func(w io.Writer) error {
			_, e := w.Write(password)
			return e
		})
	})
	return err
}

// Read a line directly from the selected controlling terminal. Use
// canonical editing, no echo for passwords, and cooperative cancellation
// while waiting. Restore its original settings on every return path.
// A private TTY avoids stdin scripts, redirected stdout/stderr and JSON.
func setupCredentialLine(ctx context.Context, tty *os.File, prompt string, secret bool) (line []byte, err error) {
	fd := int(tty.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	mode := *original
	mode.Lflag |= unix.ICANON | unix.ISIG
	if secret {
		mode.Lflag &^= unix.ECHO | unix.ECHONL
	} else {
		mode.Lflag |= unix.ECHO
	}
	if err = unix.IoctlSetTermios(fd, unix.TCSETS, &mode); err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, unix.IoctlSetTermios(fd, unix.TCSETS, original))
		if secret {
			_, e := fmt.Fprintln(tty)
			err = errors.Join(err, e)
		}
		if err != nil {
			clear(line)
			line = nil
		}
	}()
	if _, err = fmt.Fprint(tty, prompt); err != nil {
		return nil, err
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var b [1]byte
	defer clear(b[:])
	for {
		if err = ctx.Err(); err != nil {
			return line, err
		}
		n, e := unix.Poll(poll, 150)
		if errors.Is(e, unix.EINTR) {
			continue
		}
		if e != nil {
			return line, e
		}
		if n == 0 {
			continue
		}
		if poll[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return line, io.ErrClosedPipe
		}
		n, e = unix.Read(fd, b[:])
		if errors.Is(e, unix.EINTR) || errors.Is(e, unix.EAGAIN) {
			continue
		}
		if e != nil {
			return line, e
		}
		if n == 0 {
			return line, io.EOF
		}
		if b[0] == '\n' {
			return line, nil
		}
		line = append(line, b[0])
	}
}

func terminalCredentialPrintable(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// Before showing an initial credential, check the actual current panel
// hash. A completed setup may have had its password changed or its
// initial file removed. Never claim that stale material is usable.
func showSetupCredentials(tty io.Writer, result controllerHostResult) error {
	if tty == nil || result.State != "ready" || result.Setup == nil {
		return nil
	}
	if result.OwnerPasswordFile == "" {
		_, err := fmt.Fprintln(tty, "Initial password file no longer exists. Use your current dashboard credentials.")
		return err
	}
	// Host setup runs as root, but the panel config belongs to the verified
	// dedicated service UID. Do not loosen the ordinary config-reader policy.
	p, err := loadPanelConfigForUID(result.Setup.PanelConfiguration, result.panelServiceUID)
	if err != nil {
		return diagnostic.Wrap("deployment.controller_setup.credentials", err)
	}
	raw, err := readIdentityPrivate(result.OwnerPasswordFile)
	if errors.Is(err, os.ErrNotExist) {
		_, err = fmt.Fprintln(tty, "Initial password file no longer exists. Use your current dashboard credentials.")
		return err
	}
	if err != nil {
		return err
	}
	defer clear(raw)
	password := panelPasswordText(raw)
	match, err := argon2id.ComparePasswordAndHash(password, p.PasswordHash)
	if err != nil {
		return diagnostic.Wrap("deployment.controller_setup.credentials", err)
	}
	if !match || p.Owner != result.Owner {
		_, err = fmt.Fprintln(tty, "Initial credentials have changed. Use your current dashboard credentials.")
		return err
	}
	if !terminalCredentialPrintable(p.Owner) || !terminalCredentialPrintable(password) {
		_, err = fmt.Fprintln(tty, "Use the protected initial password file; its contents cannot be safely displayed in this terminal.")
		return err
	}
	// This writer is the explicitly selected local terminal, never the
	// ordinary receipt, logger, service output or remote operation data.
	_, err = fmt.Fprintf(tty, "\nDashboard sign-in (keep these details private):\nUsername: %s\nPassword: %s\n", p.Owner, password)
	return err
}
