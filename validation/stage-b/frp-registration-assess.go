//go:build ignore

// Test-only adapter for the installed FRP registration acceptance. It reads
// exact owner-local history and verified jobs, and invokes the production
// assessor. It creates no new product CLI/API or authority.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func expectation(j controller.Job, role string) (evidence.RuntimeExpectation, error) {
	c, r := j.Command, j.Receipt
	if j.State != "verified" || r == nil || r.State != "verified" || !r.Match(c) ||
		r.CurrentFence != c.Fence || r.Observed != "present" || c.Action != "ensure" {
		return evidence.RuntimeExpectation{}, errors.New("verified exact ensure receipt required")
	}
	b, err := json.Marshal(c.Resource)
	if err != nil {
		return evidence.RuntimeExpectation{}, err
	}
	e := evidence.RuntimeExpectation{Node: c.Node, Epoch: c.Epoch, Resource: c.Resource.Key(),
		Fence: c.Fence, SpecSHA256: protocol.Digest(b), FRPRole: role}
	return e, e.Validate()
}

func assess() error {
	var v struct {
		Server, Client controller.Job
		Row            controller.TelemetryHistoryRow
		Proxy          string
	}
	if err := json.NewDecoder(os.Stdin).Decode(&v); err != nil {
		return err
	}
	s, err := expectation(v.Server, "server")
	if err != nil {
		return err
	}
	c, err := expectation(v.Client, "client")
	if err != nil {
		return err
	}
	var sample evidence.ManagedFRPEvidence
	if v.Row.Sequence <= 0 || v.Row.Stream == "" || v.Row.Resource != s.Resource ||
		v.Row.PayloadSHA256 != protocol.Digest(v.Row.Payload) || json.Unmarshal(v.Row.Payload, &sample) != nil {
		return errors.New("invalid exact retained FRP observation")
	}
	result, err := evidence.AssessFRPProxyRegistration(sample, s, c, v.Client.Command.Resource, v.Proxy)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	if err := assess(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
