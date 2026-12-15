package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestOperatorInvocationPreservesRuntimeAndRoleMenus(t *testing.T) {
	for _, tc := range []struct {
		args, want                 []string
		terminal, install, console bool
	}{
		{terminal: true, console: true},
		{},
		{args: []string{"controller"}, want: []string{"-role", "controller"}, console: true},
		{args: []string{"agent"}, want: []string{"-role", "agent"}, console: true},
		{args: []string{"agent", "-config", "/etc/agent.json"}},
		{args: []string{"controller", "--config=/etc/controller.json"}},
		{args: []string{"controller", "-config", "/etc/controller.json", "-panel-config", "/etc/panel.json"}},
		{args: []string{"agent", "-help"}},
		{args: []string{"tui", "-lang", "fa"}, want: []string{"-lang", "fa"}, console: true},
		{args: []string{"install", "-plain"}, want: []string{"-plain"}, install: true, console: true},
	} {
		got, install, console := operatorInvocation(tc.args, tc.terminal)
		if !reflect.DeepEqual(got, tc.want) || install != tc.install || console != tc.console {
			t.Fatalf("%+v: got %v %v %v", tc, got, install, console)
		}
	}
}

func TestOperatorLocalRoleDiscoveryAndContext(t *testing.T) {
	run, units := t.TempDir(), t.TempDir()
	roles := discoverOperatorLocalRoles(run, units)
	if role, socket := roles.selectRole("", ""); role != "" || socket != "" {
		t.Fatal("invented installed role", role, socket)
	}
	agentDir := filepath.Join(run, "nodrix-agent")
	if err := os.Mkdir(agentDir, 0700); err != nil {
		t.Fatal(err)
	}
	agentSocket := filepath.Join(agentDir, "api.sock")
	if err := os.WriteFile(agentSocket, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if r := discoverOperatorLocalRoles(run, units); r.agent.found {
		t.Fatal("regular file counted as socket")
	}
	if err := os.Remove(agentSocket); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", agentSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	roles = discoverOperatorLocalRoles(run, units)
	if role, socket := roles.selectRole("", ""); role != "agent" || socket != agentSocket {
		t.Fatal("agent-only selection", role, socket)
	}
	if err := os.WriteFile(filepath.Join(units, "nodrix-controller.service"), []byte("[Service]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	roles = discoverOperatorLocalRoles(run, units)
	controllerSocket := filepath.Join(run, "nodrix-controller", "api.sock")
	if role, socket := roles.selectRole("", ""); role != "controller" || socket != controllerSocket {
		t.Fatal("co-located controller selection", role, socket)
	}
	for _, tc := range []struct{ role, socket, want string }{
		{"agent", "", agentSocket},
		{"controller", "", controllerSocket},
		{"agent", "/custom/agent.sock", "/custom/agent.sock"},
	} {
		role, socket := roles.selectRole(tc.role, tc.socket)
		if role != tc.role || socket != tc.want {
			t.Fatal("explicit selection changed", role, socket)
		}
	}
	var out bytes.Buffer
	// Enter the local Agent scope, leave, and use the Controller scope.
	if err := runOperatorConsoleWithRoles(context.Background(), []string{"-plain"}, strings.NewReader("7\n0\n3\n0\n0\n"), &out, false, false, roles); err != nil {
		t.Fatal(err)
	}
	raw := out.String()
	agentAt := strings.Index(raw, "Role: agent")
	controllerAt := strings.LastIndex(raw, "Role: controller")
	if agentAt < 0 || controllerAt <= agentAt || !strings.Contains(raw, "7. Local Agent") ||
		!strings.Contains(raw, "Local status and resources") || !strings.Contains(raw, "Overview and nodes") ||
		!strings.Contains(raw, "not observed") {
		t.Fatal("incorrect co-located scope/evidence", raw)
	}
	out.Reset()
	if err := runOperatorConsoleWithRoles(context.Background(), []string{"-plain", "-role", "agent"}, strings.NewReader("0\n"), &out, false, false, roles); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "7. Local Agent") || !strings.Contains(out.String(), "Role: agent") {
		t.Fatal("Agent menu offers wrong scope", out.String())
	}
}
