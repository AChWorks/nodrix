package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func (c *operatorConsole) guidedInstance() error {
	if c.role == "agent" {
		return c.guidedLocalInstance()
	}
	mode, err := c.choice("Instance workflow", "گردش کار نمونه", []string{"inspect", "action", "edit"}, "inspect")
	if err != nil {
		return err
	}
	args := []string{"-socket", c.socket}
	var result, messages bytes.Buffer
	if mode == "inspect" {
		node, err := c.required("Node ID", "شناسه نود", "")
		if err != nil {
			return err
		}
		resource, err := c.required("Exact resource key", "کلید دقیق منبع", "")
		if err != nil {
			return err
		}
		err = runOpsCommand(c.ctx, append(args, "-node", node, "-resource", resource, "authority"), nil, &result, &messages)
		c.noteLocalResponse(err)
		if err != nil {
			return err
		}
		var state struct {
			Fence            int64
			Epoch            string
			WriterGeneration string `json:"writer_generation"`
			Central          *struct {
				Spec        protocol.Resource
				OperationID string `json:"operation_id"`
			} `json:"central_desired"`
			Returned *struct {
				Spec        protocol.Resource
				OperationID string `json:"operation_id"`
			} `json:"returned_state"`
		}
		// Select the returned projection once; the exact current Controller
		// writer belongs to the observed record, not a later submission.
		if err = json.Unmarshal(result.Bytes(), &state); err != nil {
			return err
		}
		if !protocol.ValidID(state.Epoch) || !protocol.ValidWriterGeneration(state.WriterGeneration) {
			return errors.New("current Controller identity unavailable; inspect again with a compatible Controller")
		}
		source, err := c.choice("Retained record", "رکورد ثبت‌شده", []string{"central", "returned"}, "central")
		if err != nil {
			return err
		}
		selected := state.Central
		if source == "returned" {
			selected = state.Returned
		}
		if selected == nil || selected.Spec.Key() != resource || !selected.Spec.IsEngineInstance() {
			return errors.New("selected native instance record unavailable")
		}
		selection := controller.InspectSelection{ID: diagnostic.NewRequestID(), Node: node, Resource: resource, Source: source, OperationID: selected.OperationID, Fence: state.Fence, Epoch: state.Epoch, WriterGeneration: state.WriterGeneration, Lifecycle: true}
		if err = c.show(selection); err != nil {
			return err
		}
		raw, err := json.Marshal(selection)
		if err != nil {
			return err
		}
		return c.dispatch(consoleAction{action: "inspect", confirm: true}, args, raw)
	}
	id, err := c.required("Verified lifecycle inspection job ID", "شناسه بررسی تأییدشده چرخه عمر", "")
	if err != nil {
		return err
	}
	return c.guidedInstanceJob(id, mode)
}

func (c *operatorConsole) guidedInstanceJob(id, mode string) error {
	var job controller.Job
	if err := c.connectionRequest("job", []string{"-id", id}, nil, &job); err != nil {
		return err
	}
	return c.guidedInstanceFromJob(job, id, mode)
}

func (c *operatorConsole) guidedInstanceFromJob(job controller.Job, id, mode string) error {
	args := []string{"-socket", c.socket}
	var err error
	if job.Command.ID != id || job.State != "verified" || job.Receipt == nil || job.Command.InstanceLifecycle == nil || job.Command.Action != "inspect" || job.Receipt.ValidateFor(job.Command, "remote") != nil {
		return errors.New("select a verified lifecycle inspection")
	}
	if job.Receipt.LocalAuthority {
		return errors.New("selected instance is under local authority; use the local Agent workflow")
	}
	var command protocol.Command
	if mode == "edit" {
		target, e := c.guidedConfigurationTarget(job)
		if e != nil {
			return e
		}
		command, err = protocol.ConfigurationActionFromInspection(job.Command, *job.Receipt, diagnostic.NewRequestID(), target)
	} else {
		action, e := c.chooseInstanceAction(*job.Receipt, false)
		if e != nil {
			return e
		}
		command, err = protocol.InstanceActionFromInspection(job.Command, *job.Receipt, diagnostic.NewRequestID(), action)
	}
	if err != nil {
		return err
	}
	raw, err := json.Marshal(command)
	if err != nil {
		return err
	}
	return c.dispatchChecked(consoleAction{action: "preview", prepare: true}, args, raw, func(prepared protocol.Command) error {
		// The preview may assign the authenticated actor, but may not replace
		// the selected ownership/native revision or writer/fence.
		command.Actor = prepared.Actor
		if prepared.Fingerprint() != command.Fingerprint() {
			return errors.New("preview changed the selected instance operation")
		}
		return nil
	})
}
func (c *operatorConsole) chooseInstanceAction(r protocol.Receipt, local bool) (string, error) {
	if err := c.show(r); err != nil {
		return "", err
	}
	var actions []string
	if r.DesiredLifecycle == protocol.InstanceActive || r.DesiredLifecycle == protocol.InstanceStopped {
		if r.LifecycleRevision != "" && r.NativeInstanceIdentity != "" {
			actions = append(actions, "start", "stop", "restart")
			if r.NativeLifecycle == protocol.InstanceActive || r.NativeLifecycle == protocol.InstanceStopped {
				actions = append(actions, "detach")
			}
		}
	} else if (r.DesiredLifecycle == protocol.InstanceDetached || r.DesiredLifecycle == protocol.InstanceUnmanaged) && (r.NativeLifecycle == protocol.InstanceActive || r.NativeLifecycle == protocol.InstanceStopped) {
		actions = append(actions, "adopt")
	}
	if local && r.LocalAuthority && r.LifecycleRevision != "" {
		actions = append(actions, "release")
	}
	if len(actions) == 0 {
		return "", errors.New("no qualified exact lifecycle action; inspect/reconcile the selected resource")
	}
	c.line("Stop preserves configuration and claims. Detach preserves native execution. Restart may interrupt the selected instance.", "توقف پیکربندی و مالکیت را حفظ می‌کند. خروج از مدیریت اجرای بومی را حفظ می‌کند. راه‌اندازی مجدد ممکن است نمونه انتخابی را قطع کند.")
	return c.choice("Action", "عملیات", actions, "")
}

func (c *operatorConsole) guidedLocalInstance() error {
	key, err := c.required("Exact local resource key", "کلید دقیق منبع محلی", "")
	if err != nil {
		return err
	}
	var result, messages bytes.Buffer
	err = runOpsCommand(c.ctx, []string{"-socket", c.socket, "-resource", key, "local-resource"}, nil, &result, &messages)
	c.noteLocalResponse(err)
	if err != nil {
		return err
	}
	var selected struct {
		Spec           protocol.Resource
		Fence          int64
		LocalAuthority bool `json:"local_authority"`
	}
	if err = json.Unmarshal(result.Bytes(), &selected); err != nil {
		return err
	}
	if selected.Spec.Key() != key || !selected.Spec.IsEngineInstance() {
		return errors.New("exact retained local engine instance unavailable")
	}
	node, err := c.required("Expected local Agent node ID", "شناسه مورد انتظار Agent محلی", "")
	if err != nil {
		return err
	}
	epoch, err := c.required("Expected local Agent epoch", "Epoch مورد انتظار Agent محلی", "")
	if err != nil {
		return err
	}
	inspect := protocol.Command{Version: protocol.CommandInstanceLifecycleVersion, ID: diagnostic.NewRequestID(), Node: node, Epoch: epoch, Actor: fmt.Sprintf("local-uid:%d", os.Geteuid()), Fence: selected.Fence, Resource: selected.Spec, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}
	inspect.Version = inspect.WireVersion()
	if err = inspect.Validate(); err != nil {
		return err
	}
	if err = c.show(inspect); err != nil {
		return err
	}
	if err = c.confirm("Inspect this exact local instance?", "همین نمونه محلی دقیق بررسی شود؟"); err != nil {
		return err
	}
	execute := func(command protocol.Command) (protocol.Receipt, error) {
		var r protocol.Receipt
		raw, e := json.Marshal(command)
		if e != nil {
			return r, e
		}
		result.Reset()
		e = runOpsRequest(c.ctx, c.socket, "local-operation", http.MethodPost, "/v1/operations/selected", bytes.NewReader(raw), &result)
		c.noteLocalResponse(e)
		if e != nil {
			return r, e
		}
		if e = decodeConfig(bytes.NewReader(result.Bytes()), &r); e != nil {
			return r, e
		}
		if e = r.ValidateFor(command, "local"); e != nil {
			return r, e
		}
		return r, nil
	}
	r, err := execute(inspect)
	if err != nil {
		return err
	}
	if r.State != "verified" || !r.LocalAuthority {
		_ = c.show(r)
		return errors.New("verified local authority required for mutation; use existing takeover workflow if appropriate")
	}
	action, err := c.chooseInstanceAction(r, true)
	if err != nil {
		return err
	}
	command, err := protocol.InstanceActionFromInspection(inspect, r, diagnostic.NewRequestID(), action)
	if err != nil {
		return err
	}
	if err = c.show(command); err != nil {
		return err
	}
	if err = c.confirm("Request this exact local lifecycle operation?", "همین عملیات دقیق چرخه عمر محلی درخواست شود؟"); err != nil {
		return err
	}
	r, err = execute(command)
	if err != nil {
		return err
	}
	return c.show(r)
}
