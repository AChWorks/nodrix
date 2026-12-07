package nativeproc

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var ErrInvocationMismatch = errors.New("process invocation or credentials differ")

// VerifyInvocation compares only the explicitly selected argv and real and
// effective UID/GID. It neither returns command arguments nor credentials.
// Process start identity is sampled before/after these procfs reads.
func VerifyInvocation(pid int, argv []string, uid, gid uint32) error {
	if pid <= 0 || len(argv) == 0 {
		return errors.New("positive process and exact invocation required")
	}
	before, err := Start(pid)
	if err != nil {
		return err
	}
	proc := filepath.Join("/proc", strconv.Itoa(pid))
	cmd, err := os.ReadFile(filepath.Join(proc, "cmdline"))
	if err != nil {
		return err
	}
	if !bytes.Equal(cmd, []byte(strings.Join(argv, "\x00")+"\x00")) {
		return ErrInvocationMismatch
	}
	status, err := os.ReadFile(filepath.Join(proc, "status"))
	if err != nil {
		return err
	}
	var uidOK, gidOK bool
	for _, line := range strings.Split(string(status), "\n") {
		switch {
		case strings.HasPrefix(line, "Uid:"):
			f := strings.Fields(line)
			if len(f) != 5 || f[1] != strconv.FormatUint(uint64(uid), 10) || f[2] != f[1] {
				return ErrInvocationMismatch
			}
			uidOK = true
		case strings.HasPrefix(line, "Gid:"):
			f := strings.Fields(line)
			if len(f) != 5 || f[1] != strconv.FormatUint(uint64(gid), 10) || f[2] != f[1] {
				return ErrInvocationMismatch
			}
			gidOK = true
		}
	}
	if !uidOK || !gidOK {
		return errors.New("process uid/gid observation incomplete")
	}
	after, err := Start(pid)
	if err != nil {
		return err
	}
	if before != after {
		return ErrInvocationMismatch
	}
	return nil
}
