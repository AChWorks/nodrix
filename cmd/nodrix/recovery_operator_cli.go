package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

const recoveryUsage = `NODRIX local recovery
  recovery plan    -archive ZIP [-config CONTROLLER -plan FILE] [-agent-config AGENT]
  recovery apply   -archive ZIP -config CONTROLLER -plan FILE -confirm
  recovery status  -plan FILE [-config CONTROLLER]
  recovery resume  -plan FILE -config CONTROLLER -confirm [-accept-reconciled]
  recovery node backup  -config AGENT -artifact NEW_DIR
  recovery node status  -artifact DIR [-client-cert PEM]
  recovery node resolve-update -config AGENT -request REQUEST_JSON [-note TEXT] -confirm
  recovery node management-paths show [-config AGENT]
  recovery node management-paths set [-config AGENT] -primary HOST:PORT [-alternate HOST:PORT ...]
  recovery node telemetry show|inherit [-config AGENT]
  recovery node telemetry set -selection FILE [-config AGENT]
  recovery node telemetry activate [-config AGENT -unit-path UNIT -store STORE -operation ID]
  recovery node management-paths inherit [-config AGENT]
  recovery node management-paths activate [-config AGENT -unit-path UNIT -store STORE -operation ID]
  recovery node prepare -config AGENT [-replacement AGENT] -controller-cert PEM -artifact DIR [-previous KEY] [-writer-generation KEY] [-controller-client-ca PEM] -confirm
  recovery node admit   -plan FILE -config CONTROLLER -artifact DIR -manifest-sha256 DIGEST -client-cert PEM [-registration FILE] -confirm
  recovery merge   -archive NEW_ZIP -part ZIP [-part ZIP ...] [-archive-sha256 DIGEST]
  recovery backup  -config CONTROLLER -archive NEW_ZIP [-history-scope full_database|without_telemetry_history] [-references FILE]
Options: -record PATH (default PLAN.restore), -scratch DIR (system default if omitted);
plan: -daemon-uid UID, -psql PATH, -pg-restore PATH, -service NAME, -service-file PATH;
backup: -pg-dump PATH, -service NAME, -service-file PATH.
Select actual local config files and stable protected storage. No automatic service stop/start except an explicitly selected Agent settings activation,
credential distribution or destructive replacement. Verify actual endpoint and service state before activation.
`

func runRecoveryCommand(ctx context.Context, args []string, in io.Reader, out, prompts io.Writer) error {
	if len(args) == 0 {
		return guidedRecovery(ctx, in, out, prompts)
	}
	if helpArgument(args[0]) || (args[0] == "node" && len(args) == 2 && helpArgument(args[1])) {
		_, err := io.WriteString(out, recoveryUsage)
		return err
	}
	action := args[0]
	args = args[1:]
	if action == "node" {
		if len(args) == 0 {
			return operatorError("action", "select node backup, status, prepare, admit, resolve-update, management-paths or telemetry")
		}
		action += " " + args[0]
		args = args[1:]
		if action == "node management-paths" {
			return runLocalManagementPaths(ctx, args, out, prompts)
		}
		if action == "node telemetry" {
			return runLocalTelemetryConfiguration(ctx, args, out, prompts)
		}
	}
	f := flag.NewFlagSet("recovery "+action, flag.ContinueOnError)
	f.SetOutput(prompts)
	configPath := f.String("config", "", "selected local configuration")
	plan := f.String("plan", "", "private accepted plan file")
	archive := f.String("archive", "", "selected recovery archive")
	record := f.String("record", "", "restore record directory (default PLAN.restore)")
	scratch := f.String("scratch", "", "optional scratch directory")
	agentPath := f.String("agent-config", "", "optional representative replacement Agent configuration")
	replacement := f.String("replacement", "", "replacement Agent configuration")
	controllerCert := f.String("controller-cert", "", "selected destination public Controller certificate chain")
	clientCert := f.String("client-cert", "", "selected Agent public client certificate chain")
	previous := f.String("previous", "", "previous bound writer (empty for ordinary journal)")
	expectedGeneration := f.String("writer-generation", "", "optional independently accepted destination SPKI digest")
	clientCA := f.String("controller-client-ca", "", "optional selected destination client CA bundle")
	daemon := f.String("daemon-uid", "", "optional actual destination daemon UID")
	artifact := f.String("artifact", "", "private node snapshot directory")
	digest := f.String("manifest-sha256", "", "independently accepted canonical manifest digest")
	registration := f.String("registration", "", "optional explicit registration record")
	confirm := f.Bool("confirm", false, "confirm selected operation and reconciled prerequisites")
	request := f.String("request", "", "exact retained Agent update request JSON")
	note := f.String("note", "", "optional non-sensitive local reconciliation note")
	reconciled := f.Bool("accept-reconciled", false, "explicitly accept independently verified uncertain native restore outcome")
	psql := f.String("psql", "", "native psql executable")
	restore := f.String("pg-restore", "", "native pg_restore executable")
	dump := f.String("pg-dump", "", "native pg_dump executable")
	service := f.String("service", "", "native database service name")
	serviceFile := f.String("service-file", "", "native database service file")
	scope := f.String("history-scope", "", "full_database or without_telemetry_history")
	references := f.String("references", "", "optional private external reference declaration array")
	var parts []string
	f.Func("part", "selected local ZIP part (repeat for each part)", func(path string) error { parts = append(parts, path); return nil })
	archiveDigest := f.String("archive-sha256", "", "optional independently known original archive SHA256")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return operatorError("arguments", "invalid recovery arguments; use recovery help")
	}
	if f.NArg() != 0 {
		return operatorError("arguments", "unexpected recovery arguments; use recovery help")
	}
	rec := operatorRecordPath(*plan, *record)
	if action != "merge" && (len(parts) != 0 || *archiveDigest != "") {
		return operatorError("arguments", "part and archive-sha256 flags are for recovery merge")
	}
	switch action {
	case "merge":
		result, err := recovery.MergeParts(ctx, *archive, parts, recovery.ArchiveExpectation{SHA256: *archiveDigest})
		if err != nil {
			return err
		}
		return emitRecovery(out, struct {
			State  string `json:"state"`
			Bytes  uint64 `json:"bytes"`
			SHA256 string `json:"sha256"`
		}{"reassembled_verified", result.Bytes, result.SHA256})
	case "plan":
		var uid *uint32
		if *daemon != "" {
			n, err := strconv.ParseUint(*daemon, 10, 32)
			if err != nil {
				return operatorError("daemon_uid", "select a valid destination service UID")
			}
			value := uint32(n)
			uid = &value
		}
		return createOperatorPlan(ctx, *archive, *configPath, *agentPath, *plan, controller.NativeDumpProfile{Executable: *restore, Service: *service, ServiceFile: *serviceFile}, *psql, uid, out)
	case "status":
		return inspectOperatorRecovery(ctx, *plan, *configPath, rec, out)
	case "apply", "resume":
		return applyOperatorRecovery(ctx, action, *archive, *configPath, *plan, rec, *scratch, *confirm, *reconciled, out)
	case "node backup":
		var selected agentConfig
		if err := readSelectedConfig(*configPath, &selected); err != nil {
			return err
		}
		m, err := agent.BackupOfflineState(ctx, selected.Journal, selected.Node, selected.Epoch, *artifact)
		if err != nil {
			return err
		}
		return emitRecovery(out, m)
	case "node resolve-update":
		if !*confirm {
			return operatorError("confirm", "stop the selected Agent, independently reconcile its exact native worker and service state, then confirm local update resolution")
		}
		var selected agentConfig
		if err := readSelectedConfig(*configPath, &selected); err != nil {
			return err
		}
		var req protocol.AgentUpdateRequest
		if err := readSelectedConfig(*request, &req); err != nil {
			return err
		}
		resolved, err := agent.ResolveOfflineUpdate(ctx, selected.Journal, selected.Node, selected.Epoch, req, *note)
		if err != nil {
			return err
		}
		return emitRecovery(out, resolved)
	case "node status":
		return inspectOperatorNodeArtifact(ctx, *artifact, *clientCert, out)
	case "node prepare":
		return prepareOperatorNode(ctx, *configPath, *replacement, *controllerCert, *artifact, *previous, *expectedGeneration, *clientCA, *confirm, out)
	case "node admit":
		return admitOperatorNode(ctx, *plan, *configPath, rec, *artifact, *digest, *clientCert, *registration, *scratch, *confirm, out)
	case "backup":
		loaded, err := loadSelectedController(*configPath)
		if err != nil {
			return err
		}
		if *references != "" {
			if err := readSelectedConfig(*references, &loaded.material.References); err != nil {
				return err
			}
			if loaded.material.References == nil {
				return operatorError("references", "select an explicit external reference declaration array")
			}
		}
		m, err := controller.BackupSelectedRecoverySource(ctx, loaded.config.DSN, loaded.config.Epoch, *archive, loaded.material,
			controller.BackupOptions{Native: controller.NativeDumpProfile{Executable: *dump, Service: *service, ServiceFile: *serviceFile}, HistoryScope: recovery.BackupHistoryScope(*scope)})
		if err != nil {
			return err
		}
		return emitRecovery(out, m)
	default:
		return operatorError("action", "unknown recovery action; use recovery help")
	}
}

type recoveryMenuAction struct {
	en, fa       string
	args, fields []string
	confirm      bool
}

// The two interactive presentations share exact structured command
// selections, fields and effect-confirmation semantics.
func (a recoveryMenuAction) optionalField(field string) bool {
	switch field {
	case "agent-config", "replacement", "previous", "writer-generation", "controller-client-ca", "registration", "history-scope", "references":
		return true
	case "client-cert":
		return !a.confirm
	case "config":
		return a.args[0] == "plan" || a.args[0] == "status"
	case "plan":
		return a.args[0] == "plan"
	}
	return false
}

func recoveryMenuActions() []recoveryMenuAction {
	return []recoveryMenuAction{
		{"Plan", "برنامه بازیابی", []string{"plan"}, []string{"archive", "config", "plan", "agent-config"}, false},
		{"Apply", "اجرای بازیابی", []string{"apply"}, []string{"archive", "config", "plan"}, true},
		{"Status", "وضعیت بازیابی", []string{"status"}, []string{"plan", "config"}, false},
		{"Prepare node", "آماده‌سازی نود", []string{"node", "prepare"}, []string{"config", "replacement", "controller-cert", "artifact", "previous", "writer-generation", "controller-client-ca"}, true},
		{"Admit node", "پذیرش نود", []string{"node", "admit"}, []string{"plan", "config", "artifact", "manifest-sha256", "client-cert", "registration"}, true},
		{"Resume", "ادامه بازیابی", []string{"resume"}, []string{"plan", "config"}, true},
		{"Backup Controller", "پشتیبان‌گیری Controller", []string{"backup"}, []string{"config", "archive", "history-scope", "references"}, false},
		{"Backup node", "پشتیبان‌گیری نود", []string{"node", "backup"}, []string{"config", "artifact"}, false},
		{"Node artifact status", "وضعیت فایل بازیابی نود", []string{"node", "status"}, []string{"artifact", "client-cert"}, false},
	}
}

// Interactive mode is a thin consumer of the same non-interactive
// operations. It does not have another execution path or store secrets.
func guidedRecovery(ctx context.Context, in io.Reader, out, prompts io.Writer) error {
	reader := bufio.NewReader(in)
	ask := func(label string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if _, err := fmt.Fprint(prompts, label+": "); err != nil {
			return "", err
		}
		// A terminal or open pipe can block in ReadString after a signal.
		// Only one prompt read is ever outstanding. On cancellation the
		// CLI exits, releasing its input; no further prompt or operation
		// can use that reader. The buffered result also lets a completing
		// read return without a waiting receiver.
		type inputResult struct {
			line string
			err  error
		}
		result := make(chan inputResult, 1)
		go func() {
			line, err := reader.ReadString('\n')
			result <- inputResult{line, err}
		}()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case input := <-result:
			if err := ctx.Err(); err != nil {
				return "", err
			}
			return strings.TrimSpace(input.line), input.err
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		fmt.Fprint(prompts, "\nNODRIX Recovery\n1. Plan  2. Apply  3. Status  4. Prepare node\n5. Admit node  6. Resume  7. Backup Controller  8. Backup node  9. Node artifact status  0. Exit\n")
		choice, err := ask("Select")
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if choice == "0" {
			return nil
		}
		actions := recoveryMenuActions()
		n, e := strconv.Atoi(choice)
		if e != nil || n < 1 || n > len(actions) {
			fmt.Fprintln(prompts, "Unknown selection; choose an action.")
			continue
		}
		selected := actions[n-1]
		args, fields := selected.args, selected.fields
		for _, field := range fields {
			value, err := ask(field)
			if err != nil {
				return err
			}
			if value != "" {
				args = append(args, "-"+field, value)
			}
		}
		if selected.confirm {
			answer, err := ask("Confirm selected operation, applicable dependencies, isolation and recovery choices (yes/no)")
			if err != nil {
				return err
			}
			if answer != "yes" {
				fmt.Fprintln(prompts, "Canceled; no effect.")
				continue
			}
			args = append(args, "-confirm")
			if selected.args[0] == "resume" {
				answer, err := ask("If native completion is uncertain, have you independently verified termination and actual restored data (yes/no)")
				if err != nil {
					return err
				}
				if answer == "yes" {
					args = append(args, "-accept-reconciled")
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := runRecoveryCommand(ctx, args, in, out, prompts); err != nil {
			fmt.Fprintln(prompts, diagnostic.Describe(err).String())
		}
	}
}
