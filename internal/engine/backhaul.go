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
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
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
	return regularOwnedBy(path, private, 0)
}
func regularOwnedBy(path string, private bool, uid uint32) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != uid || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("untrusted protected file")
	}
	return os.ReadFile(path)
}
func ownedDir(path string) error {
	return ownedDirBy(path, 0)
}
func ownedDirBy(path string, uid uint32) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != uid || st.Mode().Perm()&0022 != 0 {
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
	return renderBackhaul(v, strings.TrimSpace(string(secret)))
}
func renderBackhaul(v protocol.Resource, token string) ([]byte, error) {
	if e := v.Validate(); e != nil {
		return nil, e
	}
	if v.Engine != "backhaul" {
		return nil, errors.New("not a Backhaul resource")
	}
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

// Verify the configured template without reading an instance or credential.
func (b Backhaul) verifyTemplate() error {
	template, e := regularOwned(b.Template, false)
	if e != nil {
		return e
	}
	if protocol.Digest(template) != b.TemplateDigest {
		return errors.New("Backhaul unit template changed")
	}
	return nil
}

func (b Backhaul) unit(ctx context.Context, unit, dir string) (map[string]string, error) {
	if e := verifyBinary(ctx, b.Binary, b.Digest); e != nil {
		return nil, e
	}
	if e := b.verifyTemplate(); e != nil {
		return nil, e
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
	if b.EngineUID <= 0 || b.EngineGID <= 0 {
		return nil, errors.New("separate unprivileged Backhaul user/group required")
	}
	u, e := user.LookupId(strconv.Itoa(b.EngineUID))
	if e != nil {
		return nil, e
	}
	g, e := user.LookupGroupId(strconv.Itoa(b.EngineGID))
	if e != nil {
		return nil, e
	}
	if (props["User"] != u.Username && props["User"] != u.Uid) || (props["Group"] != g.Name && props["Group"] != g.Gid) {
		return nil, errors.New("effective Backhaul service user/group changed")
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
	var uidOK, gidOK bool
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			f := strings.Fields(line)
			if len(f) != 5 || f[1] != strconv.Itoa(b.EngineUID) || f[2] != f[1] {
				return ErrForeign
			}
			uidOK = true
		}
		if strings.HasPrefix(line, "Gid:") {
			f := strings.Fields(line)
			if len(f) != 5 || f[1] != strconv.Itoa(b.EngineGID) || f[2] != f[1] {
				return ErrForeign
			}
			gidOK = true
		}
	}
	if !uidOK || !gidOK {
		return errors.New("cannot verify engine uid/gid")
	}
	return nil
}

// Canonical bind claims preserve existing specific-IP keys and unify all
// unspecified bind spellings. A wildcard reserves the whole protocol/port,
// because native Backhaul can use a dual-stack listener.
func bindClaim(network, endpoint string) string {
	a, err := protocol.ParseBindEndpoint(endpoint)
	if err != nil {
		return "" // only used after Resource.Validate
	}
	return network + ":" + a.String()
}

// ParseBindClaim identifies only the canonical TCP/UDP claim family,
// keeping database lookup policy in the journal rather than the adapter.
func ParseBindClaim(claim string) (network string, endpoint netip.AddrPort, ok bool) {
	network, raw, ok := strings.Cut(claim, ":")
	if !ok || network != "tcp" && network != "udp" {
		return "", netip.AddrPort{}, false
	}
	endpoint, err := protocol.ParseBindEndpoint(raw)
	return network, endpoint, err == nil
}

func BindClaimsOverlap(a, b string) bool {
	an, x, aok := ParseBindClaim(a)
	bn, y, bok := ParseBindClaim(b)
	return aok && bok && an == bn && protocol.BindEndpointsOverlap(x, y)
}

// ss represents an IPv6 dual-stack wildcard as *:port. Strip a kernel
// interface qualifier for conservative overlap detection of foreign binds;
// the typed adapter does not itself request interface-scoped sockets.
func observedBind(network, endpoint string) (claim string, scoped bool) {
	// iproute2 prints interface scope outside brackets for IPv6, e.g.
	// [::]%eth0:9000, unlike net.SplitHostPort's [::%eth0]:9000 syntax.
	if i := strings.Index(endpoint, "]%"); i >= 0 {
		if j := strings.LastIndexByte(endpoint, ':'); j > i+2 {
			endpoint, scoped = endpoint[:i+1]+endpoint[j:], true
		}
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", false
	}
	if h, _, ok := strings.Cut(host, "%"); ok {
		host, scoped = h, true
	}
	if host == "*" {
		host = "::"
	}
	return bindClaim(network, net.JoinHostPort(host, port)), scoped
}

var listenerPID = regexp.MustCompile(`pid=([0-9]+),`)

func soleListenerPID(line string, pid int) bool {
	matches := listenerPID.FindAllStringSubmatch(line, -1)
	if len(matches) == 0 {
		return false
	}
	for _, m := range matches {
		if m[1] != strconv.Itoa(pid) {
			return false
		}
	}
	return true
}

func inspectBackhaulListeners(raw string, v protocol.Resource, pid int) (bool, string) {
	control := bindClaim("tcp", v.Backhaul.Tunnel)
	expected := map[string]bool{control: false, bindClaim("tcp", v.Backhaul.Entry): false}
	if v.Backhaul.UDP {
		expected[bindClaim("udp", v.Backhaul.Entry)] = false
	}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		k, scoped := observedBind(f[0], f[4])
		if k == "" {
			continue
		}
		for want := range expected {
			if !BindClaimsOverlap(want, k) {
				continue
			}
			if !soleListenerPID(line, pid) {
				return false, "required endpoint overlaps a foreign or unverified listener"
			}
			if want != k || scoped {
				return false, "listener bind scope differs from configured endpoint"
			}
			expected[want] = true
		}
	}
	if !expected[control] {
		return false, "control listener absent"
	}
	for k, ok := range expected {
		if k != control && !ok {
			return true, "control listener verified; required entry listener absent, peer handshake and service reachability not measured"
		}
	}
	return true, "control and entry listeners verified; peer payload and address-family reachability not measured"
}

func (b Backhaul) listeners(ctx context.Context, v protocol.Resource, pid int) (bool, string, error) {
	if v.Backhaul.Role != "server" {
		return true, "client process running; peer connection not measured", nil
	}
	out, e := exec.CommandContext(ctx, b.SS, "-H", "-lntup").Output()
	if e != nil {
		return false, "", e
	}
	ok, detail := inspectBackhaulListeners(string(out), v, pid)
	return ok, detail, nil
}
func (b Backhaul) Inspect(ctx context.Context, v protocol.Resource) (Observation, error) {
	return b.inspect(ctx, v, syncDir)
}

func (b Backhaul) inspect(ctx context.Context, v protocol.Resource, syncDirectory func(string) error) (Observation, error) {
	dir, unit := b.instance(v)
	p, e := b.unit(ctx, unit, dir)
	if e != nil {
		return Observation{}, e
	}
	removing, e := b.removal(v, dir)
	if e != nil {
		return Observation{}, e
	}
	pid, e := strconv.Atoi(p["MainPID"])
	if e != nil {
		return Observation{}, e
	}
	if removing != nil {
		if pid > 0 {
			if e = b.pidOwns(pid, dir); e != nil {
				return Observation{}, e
			}
		}
		return Observation{Present: true, Owned: true, Detail: "owned Backhaul removal incomplete; explicit remove required"}, nil
	}
	exists, e := b.files(v, dir)
	if e != nil {
		return Observation{}, e
	}
	if !exists {
		if !backhaulStopped(p) {
			return Observation{Present: true, Detail: "unit exists without owned configuration"}, nil
		}
		if e = confirmBackhaulAbsence(dir, 0, syncDirectory); e != nil {
			return Observation{}, e
		}
		return Observation{Exact: true, Detail: "Backhaul configuration and removal proof durably absent; no active/enabled instance"}, nil
	}
	if pid > 0 {
		if e = b.pidOwns(pid, dir); e != nil {
			return Observation{}, e
		}
	}
	if p["ActiveState"] != "active" || p["UnitFileState"] != "enabled" || pid <= 0 {
		return Observation{Present: true, Owned: true, Detail: "owned configuration verified; service not active/enabled"}, nil
	}
	ok, detail, e := b.listeners(ctx, v, pid)
	if e != nil {
		return Observation{}, e
	}
	return Observation{Present: true, Exact: ok, Owned: true, Detail: detail}, nil
}
func (b Backhaul) Claims(v protocol.Resource) []string {
	if v.Backhaul.Role != "server" {
		return nil
	}
	c := v.Backhaul
	out := []string{bindClaim("tcp", c.Tunnel), bindClaim("tcp", c.Entry)}
	if c.UDP {
		out = append(out, bindClaim("udp", c.Entry))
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
		defer l.Close()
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

// Publish complete, fsynced instance configuration at once. A crash
// before publication cannot leave an ambiguous half-owned live directory.
func (b Backhaul) publish(v protocol.Resource, dir string) error {
	conf, mark, e := b.expected(v)
	if e != nil {
		return e
	}
	if e = ownedDir(b.Root); e != nil {
		return e
	}
	staged, e := os.MkdirTemp(b.Root, ".stage-")
	if e != nil {
		return e
	}
	defer func() {
		// Only these files within the uniquely created staging directory.
		_ = os.Remove(filepath.Join(staged, "config.toml"))
		_ = os.Remove(filepath.Join(staged, "owner.json"))
		_ = os.Remove(staged)
	}()
	if e = os.Chown(staged, 0, b.EngineGID); e != nil {
		return e
	}
	// umask 0077 is intentional for the Agent, but the engine's
	// dedicated group needs traversal of its own configuration.
	if e = os.Chmod(staged, 0750); e != nil {
		return e
	}
	if e = writeNew(filepath.Join(staged, "config.toml"), conf, 0640, b.EngineGID); e != nil {
		return e
	}
	if e = writeNew(filepath.Join(staged, "owner.json"), mark, 0600, 0); e != nil {
		return e
	}
	if e = syncDir(staged); e != nil {
		return e
	}
	if e = unix.Renameat2(unix.AT_FDCWD, staged, unix.AT_FDCWD, dir, unix.RENAME_NOREPLACE); e != nil {
		return e
	}
	return syncDir(b.Root)
}
func (b Backhaul) Ensure(ctx context.Context, v protocol.Resource) error {
	if b.ObserveInterval <= 0 {
		return NoEffect(errors.New("positive observation interval required"))
	}
	dir, unit := b.instance(v)
	removing, e := b.removal(v, dir)
	if e != nil {
		return NoEffect(e)
	}
	if removing != nil {
		return NoEffect(errors.New("finish owned Backhaul removal before ensure"))
	}
	o, e := b.Inspect(ctx, v)
	if e != nil {
		return NoEffect(e)
	}
	if o.Present {
		if o.Exact {
			return nil
		}
		if !o.Owned {
			return NoEffect(ErrForeign)
		}
	} else {
		if e = b.preflight(v); e != nil {
			return NoEffect(e)
		}
		if e = b.publish(v, dir); e != nil {
			return e
		}
	}
	if _, e = b.control(ctx, "enable", "--now", unit); e != nil {
		return e
	}
	interval := b.ObserveInterval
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
func backhaulStopped(p map[string]string) bool {
	if p["MainPID"] != "0" || (p["ActiveState"] != "inactive" && p["ActiveState"] != "failed") {
		return false
	}
	// Only observed non-enabled unit states establish absence. Unknown,
	// missing or transitional state is not evidence that removal is safe.
	switch p["UnitFileState"] {
	case "disabled", "static", "indirect", "linked", "linked-runtime":
		return true
	default:
		return false
	}
}

func (b Backhaul) Remove(ctx context.Context, v protocol.Resource) error {
	return b.remove(ctx, v, os.Remove, syncDir)
}

func (b Backhaul) remove(ctx context.Context, v protocol.Resource, remove, syncDirectory func(string) error) error {
	dir, unit := b.instance(v)
	o, e := b.inspect(ctx, v, syncDirectory)
	if e != nil {
		return NoEffect(e)
	}
	if !o.Present {
		return nil
	}
	if !o.Exact && !o.Owned {
		return NoEffect(ErrForeign)
	}
	if _, e = b.control(ctx, "disable", "--now", unit); e != nil {
		return e
	}
	p, e := b.unit(ctx, unit, dir)
	if e != nil {
		return e
	}
	if !backhaulStopped(p) {
		return errors.New("Backhaul service still present or stopping")
	}
	removing, e := b.removal(v, dir)
	if e != nil {
		return e
	}
	if removing == nil {
		if ok, e := b.files(v, dir); e != nil || !ok {
			if e != nil {
				return e
			}
			return ErrForeign
		}
		_, mark, e := b.expected(v)
		if e != nil {
			return e
		}
		if e = beginBackhaulRemoval(dir, mark, 0); e != nil {
			return e
		}
	}
	return finishBackhaulRemoval(v, dir, b.Digest, 0, remove, syncDirectory)
}
