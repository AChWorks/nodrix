package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"golang.org/x/sys/unix"
)

// The socket has no network listener. Each accepted connection runs in
// its own service, outside the Controller's filesystem and restart scope.
const guidedSocket = "/run/nodrix-update.sock"
const updateSocketUnit = `[Unit]
Description=NODRIX local Controller updates

[Socket]
ListenStream=/run/nodrix-update.sock
SocketGroup=nodrix-controller
SocketMode=0660
Accept=yes
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`
const updateServiceUnit = `[Unit]
Description=NODRIX local Controller update

[Service]
ExecStart=/usr/local/libexec/nodrix/controller/nodrix update-service
StandardInput=socket
StandardOutput=journal
StandardError=journal
UMask=0077
NoNewPrivileges=true
`

func installUpdateService(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return os.ErrPermission
	}
	if _, err := guidedControllerIdentity(ctx); err != nil {
		return err
	}
	if _, err := openUpdateDirectory(updateHome); err != nil {
		return err
	}
	for _, unit := range []struct{ name, content string }{
		{"nodrix-update@.service", updateServiceUnit}, {"nodrix-update.socket", updateSocketUnit},
	} {
		if err := ensureUpdateUnit("/etc/systemd/system", unit.name, unit.content); err != nil {
			return err
		}
	}
	if err := hostNative(ctx, "update_reload", "systemctl", "daemon-reload"); err != nil {
		return err
	}
	return hostNative(ctx, "update_socket", "systemctl", "enable", "--now", "nodrix-update.socket")
}

// A retry can reuse exact unit bytes but cannot adopt another service.
func ensureUpdateUnit(dir, name, content string) error {
	path := filepath.Join(dir, name)
	data, err := readConfigBytes(path)
	if err == nil {
		if string(data) == content {
			return nil
		}
		return diagnostic.Known("updates.unit", "conflict", errors.New("existing update unit differs from the selected installation"))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(dir, ".nodrix-unit-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = io.WriteString(f, content); err == nil {
		err = f.Chmod(0644)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Link(f.Name(), path); err != nil {
		return err
	}
	root, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Sync()
}

func updateCaller(ctx context.Context, peer *unix.Ucred) bool {
	if peer == nil {
		return false
	}
	if peer.Uid == 0 {
		return true
	}
	account, e := user.Lookup("nodrix-controller")
	if e != nil || account.Uid != strconv.FormatUint(uint64(peer.Uid), 10) {
		return false
	}
	// Do not extend a panel owner's authority to other group members.
	pid, e := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID", "--value", "nodrix-controller.service").Output()
	return e == nil && peer.Pid > 0 && strings.TrimSpace(string(pid)) == strconv.Itoa(int(peer.Pid))
}
func runUpdateService(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return os.ErrPermission
	}
	peer, err := unix.GetsockoptUcred(int(os.Stdin.Fd()), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || !updateCaller(ctx, peer) {
		return os.ErrPermission
	}
	c, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.SetReadDeadline(time.Now().Add(updateDuration("NODRIX_UPDATE_REQUEST_TIMEOUT", 30*time.Second))); err != nil {
		return err
	}
	var q updateCall
	if err = decodeConfig(c, &q); err != nil {
		return err
	}
	d, err := openUpdateDirectory(updateHome)
	if err != nil {
		return err
	}
	// Only the acknowledgement uses the connection. A client disconnect
	// cannot cancel a durably admitted update or its recovery.
	return d.handle(ctx, q, func(s updateSnapshot) {
		c.SetWriteDeadline(time.Now().Add(updateDuration("NODRIX_UPDATE_REQUEST_TIMEOUT", 30*time.Second)))
		_ = json.NewEncoder(c).Encode(s)
		c.Close()
	})
}

func callUpdateService(ctx context.Context, q updateCall) (s updateSnapshot, err error) {
	ctx, cancel := context.WithTimeout(ctx, updateDuration("NODRIX_UPDATE_REQUEST_TIMEOUT", 3*time.Minute))
	defer cancel()
	c, err := new(net.Dialer).DialContext(ctx, "unix", guidedSocket)
	if err != nil {
		return s, diagnostic.WithDetail("updates.socket", "unavailable", "local updater unavailable; run nodrix update -enable on the Controller host", err)
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err = json.NewEncoder(c).Encode(q); err != nil {
		return
	}
	if err = c.(*net.UnixConn).CloseWrite(); err != nil {
		return
	}
	if err = json.NewDecoder(c).Decode(&s); err != nil {
		return s, diagnostic.WithDetail("updates.response", "unknown", "update response unavailable; check the same operation before retrying", err)
	}
	return
}

func automaticUpdateChecks(ctx context.Context) {
	// The service owns the persistent last check, source and opt-out, so a
	// restart does not cause redundant release checks. No installation here.
	for ctx.Err() == nil {
		if _, err := os.Stat(guidedSocket); err == nil {
			_, _ = callUpdateService(ctx, updateCall{Action: "auto"})
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(updateInterval()):
		}
	}
}
