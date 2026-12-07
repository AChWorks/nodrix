package engine

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"github.com/AChWorks/nodrix/internal/nativeproc"
)

// Verify the native executable, exact configuration argument, and real and
// effective service identity. This local proof is neither remote readiness
// nor authorization to operate a process. Both native forwarding engines
// launch the pinned executable with exactly "-c <configuration>".
func verifyNativeProcess(pid int, binary, config string, uid, gid int) error {
	if pid <= 0 {
		return errors.New("missing main process")
	}
	proc := filepath.Join("/proc", strconv.Itoa(pid))
	exe, e := os.Readlink(filepath.Join(proc, "exe"))
	if e != nil {
		return e
	}
	if exe != binary {
		return ErrForeign
	}
	if uid < 0 || gid < 0 || uint64(uid) > uint64(^uint32(0)) || uint64(gid) > uint64(^uint32(0)) {
		return ErrForeign
	}
	if e = nativeproc.VerifyInvocation(pid, []string{binary, "-c", config}, uint32(uid), uint32(gid)); errors.Is(e, nativeproc.ErrInvocationMismatch) {
		return ErrForeign
	}
	return e
}
