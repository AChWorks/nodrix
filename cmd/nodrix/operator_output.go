package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Explicit structured output always keeps the existing machine error path
// even when a human invokes it from an interactive terminal.
func setupStructuredOutput(args []string) bool {
	for _, arg := range args {
		switch arg {
		case "-json", "--json", "-json=true", "--json=true", "-non-interactive", "--non-interactive", "-non-interactive=true", "--non-interactive=true":
			return true
		}
	}
	return false
}

func writeHumanCommandError(out io.Writer, operation string, err error) {
	d := diagnostic.Describe(err)
	label := "Error"
	if d.Class == "canceled" {
		label = "Canceled"
	}
	color := "31"
	if d.Class == "canceled" {
		color = "33"
	}
	label = terminalStatusLabel(label, color, os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb")
	fmt.Fprintf(out, "\n%s: %s — %s\n", label, operation, strings.TrimSpace(d.Cause))
	if d.Stage != "" {
		fmt.Fprintln(out, "Stage:", d.Stage)
	}
	if d.SQLState != "" {
		fmt.Fprintln(out, "SQLSTATE:", d.SQLState)
	}
}

func terminalStatusLabel(label, color string, enabled bool) string {
	if enabled {
		return "\x1b[1;" + color + "m" + label + "\x1b[0m"
	}
	return label
}
