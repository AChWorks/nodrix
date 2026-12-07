package nativeproc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSystemdPropertiesExactReadback(t *testing.T) {
	good := "Id=selected.service\nMainPID=0\nJob=\n"
	if p, err := SystemdProperties([]byte(good), "Id,MainPID,Job"); err != nil || p["Job"] != "" {
		t.Fatal(p, err)
	}
	for _, raw := range []string{good + "Id=foreign.service\n", "Id=selected.service\nMainPID=0\n", good + "ambiguous\n"} {
		if _, err := SystemdProperties([]byte(raw), "Id,MainPID,Job"); err == nil {
			t.Fatal("unqualified response", raw)
		}
	}
}

func TestStructuredSystemdInvocation(t *testing.T) {
	exact := []string{"/selected engine/binary", "-c", "/protected dir/config.toml"}
	for _, tc := range []struct {
		name                   string
		path                   string
		argv                   []string
		ignore, extra, wantErr bool
	}{
		{"exact", exact[0], exact, false, false, false},
		{"same rendered text different argv", exact[0], []string{exact[0], "-c", "/protected", "dir/config.toml"}, false, false, true},
		{"additional invocation", exact[0], exact, false, true, true},
		{"ignore failure", exact[0], exact, true, false, true},
		{"different executable", "/foreign", exact, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(_ context.Context, path string, args ...string) ([]byte, error) {
				if path != "/fixture/busctl" {
					t.Fatal(path)
				}
				switch {
				case strings.Contains(strings.Join(args, " "), "LoadUnit s selected.service"):
					return []byte(`{"type":"o","data":["/org/freedesktop/systemd1/unit/selected_2eservice"]}`), nil
				case args[len(args)-1] == "ExecStart":
					entry := []any{tc.path, tc.argv, tc.ignore, 0, 0, 0, 0, 0, 0, 0}
					entries := [][]any{entry}
					if tc.extra {
						entries = append(entries, entry)
					}
					return json.Marshal(map[string]any{"type": "a(sasbttttuii)", "data": entries})
				default:
					return nil, errors.New("unexpected native request")
				}
			}
			err := VerifySystemdExecStart(context.Background(), run, "/fixture/busctl", "selected.service", exact)
			if (err != nil) != tc.wantErr {
				t.Fatal(err)
			}
		})
	}
}
