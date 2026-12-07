package nativeproc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

const systemdManager = "org.freedesktop.systemd1"

type SystemdValue struct {
	Type string            `json:"type"`
	Data []json.RawMessage `json:"data"`
}

func DecodeSystemdValue(raw []byte) (SystemdValue, error) {
	var v SystemdValue
	if err := json.Unmarshal(raw, &v); err != nil {
		return v, diagnostic.Wrap("systemd.bus_decode", err)
	}
	return v, nil
}

// SystemdCommand obtains machine evidence in the native locale-independent
// format; callers select an existing native client, never a shell.
func SystemdCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, path, args...)
	c.Env = append(os.Environ(), "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat", "LC_ALL=C")
	return c.Output()
}

// VerifySystemdExecStart compares structured native invocation data for
// a selected concrete service, including the entire argv and ignore-failure
// flag. It never executes the selected service. LoadUnit can load an inactive
// service's manager object which otherwise may already be collected.
func VerifySystemdExecStart(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error), client, unit string, expected []string) error {
	if len(expected) == 0 || unit == "" || client == "" {
		return errors.New("selected native service and invocation required")
	}
	raw, err := run(ctx, client, "--system", "--json=short", "call", systemdManager,
		"/org/freedesktop/systemd1", systemdManager+".Manager", "LoadUnit", "s", unit)
	if err != nil {
		return diagnostic.Wrap("systemd.unit_object", err)
	}
	v, err := DecodeSystemdValue(raw)
	if err != nil {
		return err
	}
	var object string
	if v.Type != "o" || len(v.Data) != 1 || json.Unmarshal(v.Data[0], &object) != nil ||
		!strings.HasPrefix(object, "/org/freedesktop/systemd1/unit/") {
		return diagnostic.Known("systemd.exec", "unknown", errors.New("native unit object identity unavailable"))
	}
	raw, err = run(ctx, client, "--system", "--json=short", "get-property", systemdManager, object, systemdManager+".Service", "ExecStart")
	if err != nil {
		return diagnostic.Wrap("systemd.exec_start", err)
	}
	v, err = DecodeSystemdValue(raw)
	if err != nil {
		return err
	}
	var fields []json.RawMessage
	var path string
	var argv []string
	// Remaining fields are manager statistics rather than identity.
	if !strings.HasPrefix(v.Type, "a(sasb") || len(v.Data) != 1 ||
		json.Unmarshal(v.Data[0], &fields) != nil || len(fields) < 3 ||
		json.Unmarshal(fields[0], &path) != nil || json.Unmarshal(fields[1], &argv) != nil ||
		string(fields[2]) != "false" || path != expected[0] || !slices.Equal(argv, expected) {
		return diagnostic.Known("systemd.exec", "conflict", errors.New("effective native service invocation differs from selected invocation"))
	}
	return ctx.Err()
}

// SystemdProperties rejects missing, duplicate or malformed native
// properties. Extra observed fields are harmless and remain available.
func SystemdProperties(raw []byte, required string) (map[string]string, error) {
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			return nil, errors.New("native property response incomplete")
		}
		if _, exists := out[k]; exists {
			return nil, errors.New("ambiguous native property response")
		}
		out[k] = v
	}
	for _, k := range strings.Split(required, ",") {
		if _, ok := out[k]; !ok {
			return nil, errors.New("required native property unavailable")
		}
	}
	return out, nil
}
