package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type Backhaul struct {
	Binary, Digest, Root, Credentials, Systemctl, SS, Template, TemplateDigest string
	EngineUID, EngineGID                                                       int
	ObserveInterval                                                            time.Duration
}
type backhaulMarker struct {
	Resource string
	Spec     string
	Binary   string
	Config   string
}

func (b Backhaul) instance(v protocol.Resource) (string, string) {
	id := protocol.Digest([]byte(v.Key()))
	return filepath.Join(b.Root, id), "nodrix-backhaul@" + id + ".service"
}
func regularOwned(path string, private bool) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("untrusted protected file")
	}
	return os.ReadFile(path)
}
func ownedDir(path string) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return errors.New("untrusted engine directory")
	}
	return nil
}
func (b Backhaul) config(v protocol.Resource) ([]byte, error) {
	if e := ownedDir(b.Credentials); e != nil {
		return nil, e
	}
	secret, e := regularOwned(filepath.Join(b.Credentials, v.Backhaul.Credential), true)
	if e != nil {
		return nil, fmt.Errorf("local Backhaul credential unavailable: %w", e)
	}
	token := strings.TrimSpace(string(secret))
	// Reject control bytes rather than quoting a potentially invalid TOML
	// secret. Credential strength is chosen by the operator/provisioner.
	if token == "" {
		return nil, errors.New("empty Backhaul credential")
	}
	for _, c := range token {
		if c < 33 || c > 126 {
			return nil, errors.New("unsupported credential characters")
		}
	}
	c := v.Backhaul
	var out strings.Builder
	fmt.Fprintf(&out, "[%s]\ntransport = %s\ntoken = %s\nskip_optz = true\nlog_level = \"info\"\n", c.Role, strconv.Quote(c.Transport), strconv.Quote(token))
	if c.Role == "server" {
		fmt.Fprintf(&out, "bind_addr = %s\naccept_udp = %t\nports = [%s]\n", strconv.Quote(c.Tunnel), c.UDP, strconv.Quote(c.Entry+"="+c.Backend))
	} else {
		fmt.Fprintf(&out, "remote_addr = %s\n", strconv.Quote(c.Tunnel))
	}
	out.WriteString("pprof = false\nsniffer = false\nweb_port = 0\n")
	return []byte(out.String()), nil
}
func (b Backhaul) expected(v protocol.Resource) ([]byte, []byte, error) {
	data, e := b.config(v)
	if e != nil {
		return nil, nil, e
	}
	spec, _ := json.Marshal(v)
	mark, e := json.Marshal(backhaulMarker{v.Key(), protocol.Digest(spec), b.Digest, protocol.Digest(data)})
	return data, mark, e
}
func (b Backhaul) control(ctx context.Context, args ...string) (string, error) {
	out, e := exec.CommandContext(ctx, b.Systemctl, args...).Output()
	if e != nil {
		return "", fmt.Errorf("systemctl %s: %w", args[0], e)
	}
	return string(out), nil
}
func (b Backhaul) unit(ctx context.Context, unit, dir string) (map[string]string, error) {
	if e := verifyBinary(b.Binary, b.Digest); e != nil {
		return nil, e
	}
	template, e := regularOwned(b.Template, false)
	if e != nil {
		return nil, e
	}
	if protocol.Digest(template) != b.TemplateDigest {
		return nil, errors.New("Backhaul unit template changed")
	}
	out, e := b.control(ctx, "show", unit, "--no-pager", "--property=LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths,MainPID,ExecStart,User,Group")
	if e != nil {
		return nil, e
	}
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			props[k] = v
		}
	}
	if props["LoadState"] != "loaded" || props["FragmentPath"] != b.Template || props["DropInPaths"] != "" || !strings.Contains(props["ExecStart"], "path="+b.Binary+" ; argv[]="+b.Binary+" -c "+filepath.Join(dir, "config.toml")+" ;") {
		return nil, errors.New("effective Backhaul unit identity not qualified")
	}
	return props, nil
}
func (b Backhaul) files(v protocol.Resource, dir string) (bool, error) {
	if e := ownedDir(dir); errors.Is(e, os.ErrNotExist) {
		return false, nil
	} else if e != nil {
		return false, e
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return false, e
	}
	if len(entries) != 2 {
		return false, errors.New("unexpected Backhaul instance files")
	}
	conf, mark, e := b.expected(v)
	if e != nil {
		return false, e
	}
	actual, e := regularOwned(filepath.Join(dir, "config.toml"), false)
	if e != nil {
		return false, e
	}
	marker, e := regularOwned(filepath.Join(dir, "owner.json"), true)
	if e != nil {
		return false, e
	}
	if !bytes.Equal(actual, conf) || !bytes.Equal(marker, mark) {
		return false, ErrForeign
	}
	return true, nil
}
func (b Backhaul) pidOwns(pid int, dir string) error {
	if pid <= 0 {
		return errors.New("missing main process")
	}
	proc := filepath.Join("/proc", strconv.Itoa(pid))
	exe, e := os.Readlink(filepath.Join(proc, "exe"))
	if e != nil {
		return e
	}
	if exe != b.Binary {
		return ErrForeign
	}
	cmd, e := os.ReadFile(filepath.Join(proc, "cmdline"))
	if e != nil {
		return e
	}
	want := []byte(b.Binary + "\x00-c\x00" + filepath.Join(dir, "config.toml") + "\x00")
	if !bytes.Equal(cmd, want) {
		return ErrForeign
	}
	status, e := os.ReadFile(filepath.Join(proc, "status"))
	if e != nil {
		return e
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			f := strings.Fields(line)
			if len(f) != 5 || f[1] != strconv.Itoa(b.EngineUID) || f[2] != f[1] {
				return ErrForeign
			}
			return nil
		}
	}
	return errors.New("cannot verify engine uid")
}
func canonicalEndpoint(s string) string {
	a, e := netip.ParseAddrPort(s)
	if e != nil {
		return s
	}
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()).String()
}
func (b Backhaul) listeners(ctx context.Context, v protocol.Resource, pid int) (bool, string, error) {
	if v.Backhaul.Role != "server" {
		return true, "client process running; peer connection not measured", nil
	}
	out, e := exec.CommandContext(ctx, b.SS, "-H", "-lntup").Output()
	if e != nil {
		return false, "", e
	}
	control := "tcp:" + canonicalEndpoint(v.Backhaul.Tunnel)
	expected := map[string]bool{control: false, "tcp:" + canonicalEndpoint(v.Backhaul.Entry): false}
	if v.Backhaul.UDP {
		expected["udp:"+canonicalEndpoint(v.Backhaul.Entry)] = false
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 7 {
			continue
		}
		k := f[0] + ":" + canonicalEndpoint(f[4])
		if _, ok := expected[k]; ok {
			if !strings.Contains(line, "pid="+strconv.Itoa(pid)+",") {
				return false, "required endpoint occupied by another process", nil
			}
			expected[k] = true
		}
	}
	if !expected[control] {
		return false, "control listener absent", nil
	}
	for k, ok := range expected {
		if k != control && !ok {
			return true, "control listener verified; entry listener awaits peer handshake, service reachability not proven", nil
		}
	}
	return true, "control and entry listeners verified; peer payload not measured", nil
}
func (b Backhaul) Inspect(ctx context.Context, v protocol.Resource) (Observation, error) {
	dir, unit := b.instance(v)
	p, e := b.unit(ctx, unit, dir)
	if e != nil {
		return Observation{}, e
	}
	exists, e := b.files(v, dir)
	if e != nil {
		return Observation{}, e
	}
	pid, e := strconv.Atoi(p["MainPID"])
	if e != nil {
		return Observation{}, e
	}
	if !exists {
		if pid != 0 || p["ActiveState"] == "active" || p["UnitFileState"] == "enabled" {
			return Observation{true, false, "unit exists without owned configuration"}, nil
		}
		return Observation{false, true, "Backhaul configuration and active/enabled instance absent"}, nil
	}
	if p["ActiveState"] != "active" || p["UnitFileState"] != "enabled" || pid <= 0 {
		return Observation{true, false, "owned files present, service not active/enabled"}, nil
	}
	if e = b.pidOwns(pid, dir); e != nil {
		return Observation{}, e
	}
	ok, detail, e := b.listeners(ctx, v, pid)
	if e != nil {
		return Observation{}, e
	}
	return Observation{true, ok, detail}, nil
}
func (b Backhaul) Claims(v protocol.Resource) []string {
	if v.Backhaul.Role != "server" {
		return nil
	}
	c := v.Backhaul
	out := []string{"tcp:" + canonicalEndpoint(c.Tunnel), "tcp:" + canonicalEndpoint(c.Entry)}
	if c.UDP {
		out = append(out, "udp:"+canonicalEndpoint(c.Entry))
	}
	return out
}
func (b Backhaul) preflight(v protocol.Resource) error {
	// Probe exact local binds before writing any file. Kernel binding also
	// detects existing wildcard conflicts; a later race is handled by readback.
	if v.Backhaul.Role != "server" {
		return nil
	}
	c := v.Backhaul
	for _, endpoint := range []string{c.Tunnel, c.Entry} {
		l, e := net.Listen("tcp", endpoint)
		if e != nil {
			return fmt.Errorf("required TCP bind unavailable: %w", e)
		}
		l.Close()
	}
	if c.UDP {
		l, e := net.ListenPacket("udp", c.Entry)
		if e != nil {
			return fmt.Errorf("required UDP bind unavailable: %w", e)
		}
		l.Close()
	}
	return nil
}
func writeNew(path string, data []byte, mode os.FileMode, gid int) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = f.Chown(0, gid); e != nil {
		return e
	}
	if e = f.Chmod(mode); e != nil {
		return e
	}
	if _, e = f.Write(data); e != nil {
		return e
	}
	return f.Sync()
}
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func (b Backhaul) Ensure(ctx context.Context, v protocol.Resource) error {
	dir, unit := b.instance(v)
	o, e := b.Inspect(ctx, v)
	if e != nil {
		return e
	}
	if o.Present {
		if o.Exact {
			return nil
		}
		return ErrForeign
	}
	if e = b.preflight(v); e != nil {
		return e
	}
	conf, mark, e := b.expected(v)
	if e != nil {
		return e
	}
	if e = ownedDir(b.Root); e != nil {
		return e
	}
	if e = os.Mkdir(dir, 0750); e != nil {
		return e
	}
	if e = os.Chown(dir, 0, b.EngineGID); e != nil {
		return e
	}
	if e = writeNew(filepath.Join(dir, "config.toml"), conf, 0640, b.EngineGID); e != nil {
		return e
	}
	if e = writeNew(filepath.Join(dir, "owner.json"), mark, 0600, 0); e != nil {
		return e
	}
	if e = syncDir(dir); e != nil {
		return e
	}
	if e = syncDir(b.Root); e != nil {
		return e
	}
	if _, e = b.control(ctx, "enable", "--now", unit); e != nil {
		return e
	}
	interval := b.ObserveInterval
	if interval <= 0 {
		return errors.New("positive observation interval required")
	}
	for {
		o, e = b.Inspect(ctx, v)
		if e == nil && o.Present && o.Exact {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Backhaul start verification: %w", ctx.Err())
		case <-time.After(interval):
		}
	}
}
func (b Backhaul) Remove(ctx context.Context, v protocol.Resource) error {
	dir, unit := b.instance(v)
	o, e := b.Inspect(ctx, v)
	if e != nil {
		return e
	}
	if !o.Present {
		return nil
	}
	if !o.Exact {
		return ErrForeign
	}
	if _, e = b.control(ctx, "disable", "--now", unit); e != nil {
		return e
	}
	p, e := b.unit(ctx, unit, dir)
	if e != nil {
		return e
	}
	if p["ActiveState"] == "active" || p["MainPID"] != "0" || p["UnitFileState"] == "enabled" {
		return errors.New("Backhaul service still present")
	}
	if ok, e := b.files(v, dir); e != nil || !ok {
		if e != nil {
			return e
		}
		return ErrForeign
	}
	for _, n := range []string{"config.toml", "owner.json"} {
		if e = os.Remove(filepath.Join(dir, n)); e != nil {
			return e
		}
	}
	if e = os.Remove(dir); e != nil {
		return e
	}
	return syncDir(b.Root)
}
