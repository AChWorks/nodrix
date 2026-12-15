package main

import (
	"os"
	"path/filepath"
)

// Bare role commands share the interactive consumer. Explicit native
// runtime flags, including -config and -help, retain their existing parser.
func operatorInvocation(args []string, terminal bool) ([]string, bool, bool) {
	if len(args) == 0 {
		return nil, false, terminal
	}
	switch args[0] {
	case "tui", "install":
		return args[1:], args[0] == "install", true
	case "controller", "agent":
		if len(args) == 1 {
			return []string{"-role", args[0]}, false, true
		}
	}
	return nil, false, false
}

type operatorLocalRole struct {
	socket string
	found  bool
}

type operatorLocalRoles struct {
	controller, agent operatorLocalRole
}

// Discover the ordinary installer paths, even for a stopped installed role.
// Filesystem evidence only selects a convenient local endpoint; neither a
// socket nor a unit file is a claim of live readiness or local authorization.
// Custom layouts remain selectable through -role/-socket and the menu.
func discoverOperatorLocalRoles(runDir string, unitDirs ...string) operatorLocalRoles {
	observe := func(role string) operatorLocalRole {
		name := "nodrix-" + role
		r := operatorLocalRole{socket: filepath.Join(runDir, name, "api.sock")}
		if st, err := os.Lstat(r.socket); err == nil && st.Mode()&os.ModeSocket != 0 {
			r.found = true
		}
		for _, dir := range unitDirs {
			if st, err := os.Stat(filepath.Join(dir, name+".service")); err == nil && st.Mode().IsRegular() {
				r.found = true
			}
		}
		return r
	}
	return operatorLocalRoles{controller: observe("controller"), agent: observe("agent")}
}

func (r operatorLocalRoles) selectRole(role, socket string) (string, string) {
	if socket != "" {
		return role, socket
	}
	if role == "" {
		switch {
		case r.controller.found:
			role = "controller"
		case r.agent.found:
			role = "agent"
		}
	}
	switch role {
	case "controller":
		return role, r.controller.socket
	case "agent":
		return role, r.agent.socket
	default:
		return "", ""
	}
}

// The co-located Agent is a local operation scope, not another Controller
// or a second CLI implementation. Restore the selected Controller context
// on return, including its independent last-read evidence.
func (c *operatorConsole) localAgentMenu() error {
	role, socket, response := c.role, c.socket, c.lastLocalResponse
	defer func() {
		c.role, c.socket, c.lastLocalResponse = role, socket, response
	}()
	c.role, c.socket, c.lastLocalResponse = "agent", c.localRoles.agent.socket, ""
	return c.operationsMenu()
}
