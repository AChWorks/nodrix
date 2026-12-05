// Package nativeproc provides passive Linux process incarnation evidence.
package nativeproc

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Start reads the kernel's start time ticks (field 22). Process comm may
// contain spaces, newlines and parentheses. The last ')' ends that field.
// This value is local to a boot, not a wall-clock timestamp.
func Start(pid int) (string, error) {
	if pid <= 0 {
		return "", errors.New("positive process identity required")
	}
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", err
	}
	return parseStart(string(raw))
}
func parseStart(raw string) (string, error) {
	i := strings.LastIndexByte(raw, ')')
	if i < 0 {
		return "", errors.New("process start identity unavailable")
	}
	f := strings.Fields(raw[i+1:])
	if len(f) <= 19 {
		return "", errors.New("process stat truncated")
	}
	if _, err := strconv.ParseUint(f[19], 10, 64); err != nil {
		return "", err
	}
	return f[19], nil
}
