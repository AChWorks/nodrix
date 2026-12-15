package main

import (
	"fmt"
	"io"

	"github.com/AChWorks/nodrix/internal/deployment"
)

func writeOperatorCommand(out io.Writer, status *deployment.OperatorCommandStatus) {
	if status == nil {
		return
	}
	switch status.State {
	case "available":
		fmt.Fprintln(out, "Local command:", status.Path, "(nodrix, nodrix controller, nodrix agent)")
	case "absent":
		fmt.Fprintln(out, "Local command: no ordinary owned application installed")
	default:
		fmt.Fprintln(out, "Local command:", status.Path, "unconfirmed:", status.Detail)
		fmt.Fprintln(out, "Use the explicit installed role executable; after resolving the issue run its 'setup command' action.")
	}
}
