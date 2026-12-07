package deployment

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/nativeproc"
)

// FileEvidence describes an observed file, not its provenance, suitability
// for privileged execution, or ownership of the application/service.
type FileEvidence struct {
	artifact.Identity
	UID        uint32 `json:"uid"`
	GID        uint32 `json:"gid"`
	Mode       uint32 `json:"mode"`
	Device     uint64 `json:"device"`
	Inode      uint64 `json:"inode"`
	ELFMachine string `json:"elf_machine,omitempty"`
	ELFClass   string `json:"elf_class,omitempty"`
}
type DiskEvidence struct {
	SelectedPath string        `json:"selected_path"`
	ResolvedPath string        `json:"resolved_path,omitempty"`
	State        string        `json:"state"`
	File         *FileEvidence `json:"file,omitempty"`
	Reason       string        `json:"reason,omitempty"`
}
type ProcessEvidence struct {
	PID        int           `json:"pid"`
	StartTicks string        `json:"start_ticks,omitempty"`
	BootID     string        `json:"boot_id,omitempty"`
	Executable string        `json:"executable,omitempty"`
	State      string        `json:"state"`
	File       *FileEvidence `json:"file,omitempty"`
	Reason     string        `json:"reason,omitempty"`
}
type Observation struct {
	StartedAt  time.Time        `json:"started_at"`
	FinishedAt time.Time        `json:"finished_at"`
	HostOS     string           `json:"host_os"`
	HostArch   string           `json:"host_arch"`
	Disk       DiskEvidence     `json:"disk"`
	Running    *ProcessEvidence `json:"running,omitempty"`
	// Compare sequential observations; this is not an atomic host snapshot.
	// Same bytes is not the same inode. A running unlinked executable is
	// still observable even when a different version now exists on disk.
	Relation string `json:"relation"`
}

// Observe inspects an explicitly selected installed executable and,
// optionally, a caller-selected main PID. It does not search arbitrary
// processes, execute candidate files, parse service config/argv/environ,
// or assert service readiness or adoption. No absent PID is inferred
// from a missing on-disk executable.
func Observe(ctx context.Context, path string, pid *int) (out Observation, err error) {
	out = Observation{StartedAt: time.Now().UTC(), HostOS: runtime.GOOS, HostArch: runtime.GOARCH, Relation: "unmeasured"}
	defer func() { out.FinishedAt = time.Now().UTC() }()
	if !filepath.IsAbs(path) || pid != nil && *pid <= 0 {
		return out, diagnostic.Known("deployment.observe.selection", "validation", errors.New("absolute executable path and positive selected PID required"))
	}
	out.Disk = observeDisk(ctx, path)
	if pid != nil {
		p := observeProcess(ctx, *pid)
		out.Running = &p
		if out.Disk.File != nil && p.File != nil {
			a, b := out.Disk.File, p.File
			switch {
			case a.Identity != b.Identity:
				out.Relation = "different_bytes"
			case a.Device == b.Device && a.Inode == b.Inode:
				out.Relation = "same_file"
			default:
				out.Relation = "same_bytes_different_file"
			}
		}
	}
	// Missing/unreadable inputs are explicit partial observations. A
	// cancellation stops acquisition and is also returned to the caller.
	return out, ctx.Err()
}
func observeDisk(ctx context.Context, path string) DiskEvidence {
	out := DiskEvidence{SelectedPath: path, State: "unknown"}
	fail := func(err error) DiskEvidence { out.Reason = diagnostic.Describe(err).Class; return out }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if errors.Is(err, os.ErrNotExist) {
		// A dangling link is not equivalent to a free installation pathname.
		_, lookup := os.Lstat(path)
		switch {
		case lookup == nil:
			out.Reason = "unresolved_path"
			return out
		case errors.Is(lookup, os.ErrNotExist):
			out.State = "absent"
			return out
		default:
			return fail(lookup)
		}

	}
	if err != nil {
		return fail(err)
	}
	out.ResolvedPath = resolved
	f, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	info, st, err := observeFile(ctx, f)
	if err != nil {
		return fail(err)
	}
	again, err := filepath.EvalSymlinks(path)
	if err != nil || again != resolved {
		out.Reason = "path_changed_during_observation"
		return out
	}
	now, err := os.Stat(resolved)
	if err != nil || !sameObservation(st, now) {
		out.Reason = "file_changed_during_observation"
		return out
	}
	out.State, out.File = "observed", &info
	return out
}

// ObserveRunningProcess reads the kernel-selected executable directly.
// It avoids hashing a separate disk path when only process evidence is
// needed. A partial observation is explicitly unknown.
func ObserveRunningProcess(ctx context.Context, pid int) ProcessEvidence {
	if pid <= 0 {
		return ProcessEvidence{PID: pid, State: "unknown", Reason: "invalid_process_selection"}
	}
	return observeProcess(ctx, pid)
}

func observeProcess(ctx context.Context, pid int) ProcessEvidence {
	out := ProcessEvidence{PID: pid, State: "unknown"}
	fail := func(err error) ProcessEvidence { out.Reason = diagnostic.Describe(err).Class; return out }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	boot, err := nativeproc.BootID()
	if err != nil {
		return fail(err)
	}
	out.BootID = boot
	start, err := nativeproc.Start(pid)
	if err != nil {
		return fail(err)
	}
	out.StartTicks = start
	path := filepath.Join("/proc", strconv.Itoa(pid), "exe")
	target, err := os.Readlink(path)
	if err != nil {
		return fail(err)
	}
	out.Executable = target
	// procfs exe is a kernel magic link. Its opened file describes actual
	// executable bytes, including deleted/replaced installed paths.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	info, st, err := observeFile(ctx, f)
	if err != nil {
		return fail(err)
	}
	current, err := nativeproc.Start(pid)
	if err != nil || current != start {
		out.Reason = "process_changed_during_observation"
		return out
	}
	now, err := os.Stat(path)
	if err != nil || !sameObservation(st, now) {
		out.Reason = "process_executable_changed_during_observation"
		return out
	}
	targetNow, err := os.Readlink(path)
	if err != nil || targetNow != target {
		out.Reason = "process_executable_changed_during_observation"
		return out
	}
	out.State, out.File = "observed", &info
	return out
}
func observeFile(ctx context.Context, f *os.File) (FileEvidence, os.FileInfo, error) {
	var out FileEvidence
	before, err := f.Stat()
	if err != nil {
		return out, nil, err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() {
		return out, nil, errors.New("selected executable is not a regular file")
	}
	out.Identity, err = artifact.Hash(ctx, f)
	if err != nil {
		return out, nil, err
	}
	if out.Bytes != before.Size() {
		return FileEvidence{}, nil, errors.New("file size changed during observation")
	}
	out.UID, out.GID, out.Mode, out.Device, out.Inode = st.Uid, st.Gid, uint32(before.Mode().Perm()), uint64(st.Dev), st.Ino
	// The fixed ELF identification is advisory only, not an ELF loader
	// or compatibility verdict. Do not parse arbitrary section tables or
	// build-info strings in untrusted installed artifacts.
	out.ELFMachine, out.ELFClass = elfIdentity(f)

	after, err := f.Stat()
	if err != nil {
		return FileEvidence{}, nil, err
	}
	if !sameObservation(before, after) {
		return FileEvidence{}, nil, errors.New("file changed during observation")
	}
	if err := ctx.Err(); err != nil {
		return FileEvidence{}, nil, err
	}
	return out, after, nil
}
func sameObservation(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Size() != b.Size() || a.Mode() != b.Mode() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid && x.Ctim == y.Ctim
}

// Fixed fields are valid for both 32- and 64-bit ELF headers. Nothing in
// the input chooses a read length, offset, allocation or executable action.
func elfIdentity(r io.ReaderAt) (machine, class string) {
	var h [20]byte
	if _, err := r.ReadAt(h[:], 0); err != nil || string(h[:4]) != elf.ELFMAG || h[elf.EI_VERSION] != byte(elf.EV_CURRENT) {
		return "", ""
	}
	c := elf.Class(h[elf.EI_CLASS])
	if c != elf.ELFCLASS32 && c != elf.ELFCLASS64 {
		return "", ""
	}
	var order binary.ByteOrder
	switch elf.Data(h[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
		order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		order = binary.BigEndian
	default:
		return "", ""
	}
	return elf.Machine(order.Uint16(h[18:20])).String(), c.String()
}
