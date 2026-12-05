package engine

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	cmd, e := os.ReadFile(filepath.Join(proc, "cmdline"))
	if e != nil {
		return e
	}
	want := []byte(binary + "\x00-c\x00" + config + "\x00")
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
			if len(f) != 5 || f[1] != strconv.Itoa(uid) || f[2] != f[1] {
				return ErrForeign
			}
			uidOK = true
		}
		if strings.HasPrefix(line, "Gid:") {
			f := strings.Fields(line)
			if len(f) != 5 || f[1] != strconv.Itoa(gid) || f[2] != f[1] {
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
