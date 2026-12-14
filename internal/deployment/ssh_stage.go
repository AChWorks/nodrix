package deployment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// SSHStageSelection describes a caller-owned bootstrap directory under an
// independently selected trusted remote parent. Member identity comes from
// S2 (or an explicitly verified local selection), never the remote server.
// An incomplete directory is not an executable installation receipt.
type SSHStageSelection struct {
	Directory string    `json:"directory"`
	Selection Selection `json:"selection"`
}

type SSHStageResult struct {
	Directory string `json:"directory"`
	Verified  bool   `json:"verified"`
	Reused    bool   `json:"reused"`
	// File sync support does not establish remote directory durability.
	FilesSynced bool `json:"files_synced"`
}

// Validate checks the exact selection without contacting a remote host.
func (s SSHStageSelection) Validate() error {
	if !remotePath(s.Directory) || s.Directory == "/" {
		return sshFailure("stage_selection", "validation", "select an absolute non-root remote bootstrap directory")
	}
	return s.Selection.validate()
}

func sshStageError(stage, class, detail string, err error) error {
	// Remote paths, errors and server-controlled messages can contain
	// sensitive material. Preserve the cause without exposing its text.
	if err == nil {
		err = errors.New(detail)
	}
	return diagnostic.WithDetail("deployment.ssh.stage."+stage, class, detail, err)
}

func withSFTP(ctx context.Context, client *ssh.Client, fn func(*sftp.Client) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c, err := sftp.NewClient(client)
	if err != nil {
		return sshStageError("subsystem", "unavailable", "selected SSH endpoint did not establish SFTP; manual staging remains available", err)
	}
	defer c.Close()
	return fn(c)
}

func remotePrivate(info os.FileInfo, directory bool, uid uint32) bool {
	stat, ok := info.Sys().(*sftp.FileStat)
	return ok && stat.UID == uid && info.Mode().Perm()&0077 == 0 &&
		(directory && info.IsDir() || !directory && info.Mode().IsRegular())
}

func inspectSSHStage(ctx context.Context, client *ssh.Client, c *sftp.Client, selected SSHStageSelection) error {
	parent, err := c.Lstat(path.Dir(selected.Directory))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 {
		return sshStageError("parent", "configuration", "select an existing protected remote parent directory", err)
	}
	dir, err := c.Lstat(selected.Directory)
	if err != nil {
		return sshStageError("directory", "observation", "cannot inspect selected remote stage", err)
	}
	attrs, ok := dir.Sys().(*sftp.FileStat)
	if !ok || !remotePrivate(dir, true, attrs.UID) {
		return sshFailure("stage_directory", "integrity", "remote stage is not a private directory")
	}
	entries, err := c.ReadDir(selected.Directory)
	if err != nil {
		return sshStageError("inventory", "observation", "cannot inspect remote member inventory", err)
	}
	if len(entries) != len(selected.Selection.Members) {
		return sshFailure("stage_inventory", "conflict", "remote stage incomplete or differs; retain it for reconciliation and select a fresh directory if needed")
	}
	for _, m := range selected.Selection.Members {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := path.Join(selected.Directory, m.Name)
		info, err := c.Lstat(name)
		if err != nil {
			return sshStageError("member", "observation", "cannot inspect selected remote member", err)
		}
		mode := os.FileMode(0600)
		if m.Executable {
			mode = 0700
		}
		if !remotePrivate(info, false, attrs.UID) || info.Mode().Perm() != mode || info.Size() != m.Bytes {
			return sshFailure("stage_member", "integrity", "remote member identity or private mode differs")
		}
		// The pinned endpoint can hash its own bytes without downloading
		// the staged artifact again. Keep the same SFTP ownership, size,
		// inventory and stability checks on both verification paths.
		digest, available, err := remoteStageDigest(ctx, client, name)
		if err != nil {
			return err
		}
		if available {
			if digest != m.SHA256 {
				return sshStageError("readback", "integrity", "remote member bytes could not be verified against selection", nil)
			}
		} else if err := inspectSSHMemberBytes(ctx, c, name, m); err != nil {
			return err
		}
		after, err := c.Lstat(name)
		if err != nil || !remotePrivate(after, false, attrs.UID) || after.Size() != info.Size() ||
			after.Mode() != info.Mode() || !after.ModTime().Equal(info.ModTime()) {
			return sshStageError("member_changed", "conflict", "remote stage member changed during inspection", err)
		}
	}
	after, err := c.Lstat(selected.Directory)
	if err != nil || !remotePrivate(after, true, attrs.UID) || after.Mode() != dir.Mode() || !after.ModTime().Equal(dir.ModTime()) {
		return sshStageError("directory_changed", "conflict", "remote stage directory changed during inspection", err)
	}
	return ctx.Err()
}

// A remote command is a fixed read-only digest observation, not an
// executable selected from the stage. SFTP-only accounts and hosts without
// a compatible checksum command retain the existing full-byte verification.
// A successfully observed mismatching digest is an integrity failure.
func remoteStageDigest(ctx context.Context, client *ssh.Client, name string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if !remotePath(name) {
		return "", false, sshFailure("stage_member", "validation", "select an absolute remote stage member")
	}
	session, err := client.NewSession()
	if err != nil {
		return "", false, ctx.Err()
	}
	defer session.Close()
	// Do not allocate memory in proportion to untrusted remote stdout.
	out := &stageDigestOutput{}
	session.Stdout, session.Stderr = out, io.Discard
	err = session.Run("LC_ALL=C sha256sum < " + shellLiteral(name))
	if canceled := ctx.Err(); canceled != nil {
		return "", false, canceled
	}
	if err != nil || out.overflow {
		return "", false, nil
	}
	digest, ok := strings.CutSuffix(string(out.data[:out.n]), "  -\n")
	if !ok || !protocol.ValidDigest(digest) {
		return "", false, nil
	}
	return digest, true, nil
}

type stageDigestOutput struct {
	data     [68]byte // 64 hex digits, two spaces, "-", newline
	n        int
	overflow bool
}

func (b *stageDigestOutput) Write(p []byte) (int, error) {
	n := copy(b.data[b.n:], p)
	b.n += n
	b.overflow = b.overflow || n != len(p)
	return len(p), nil
}

func inspectSSHMemberBytes(ctx context.Context, c *sftp.Client, name string, m Member) error {
	f, err := c.Open(name)
	if err != nil {
		return sshStageError("readback", "observation", "cannot read selected remote member", err)
	}
	actual, err := artifact.Hash(ctx, io.LimitReader(f, m.Bytes))
	if err == nil {
		var extra [1]byte
		n, e := io.ReadFull(f, extra[:])
		if n != 0 || !errors.Is(e, io.EOF) {
			err = errors.New("remote member contains trailing or unreadable bytes")
		}
	}
	err = errors.Join(err, f.Close())
	if err != nil || actual != m.Identity {
		return sshStageError("readback", "integrity", "remote member bytes could not be verified against selection", err)
	}
	return nil
}

// InspectSSHStage supports explicit reconciliation after disconnect. It
// never changes a remote file or grants activation authority.
func InspectSSHStage(ctx context.Context, access SSHAccess, selected SSHStageSelection) error {
	if err := selected.Validate(); err != nil {
		return err
	}
	return withSSH(ctx, access, func(client *ssh.Client) error {
		return withSFTP(ctx, client, func(c *sftp.Client) error {
			return inspectSSHStage(ctx, client, c, selected)
		})
	})
}

// StageSSH transfers a previously verified local S2 stage. The new
// directory is exclusively created, protected before uploading any bytes,
// and never reused for writes. Each file is exclusive, with exact readback
// before the caller can consume the stage. Existing complete exact bytes
// can be reused; partial/foreign state is never overwritten or deleted.
// The selected account and remote parent must be trusted and stable;
// SFTP readback cannot defend against a malicious authenticated server.
func StageSSH(ctx context.Context, access SSHAccess, local string, selected SSHStageSelection) (result SSHStageResult, err error) {
	result.Directory = selected.Directory
	if err = selected.Validate(); err != nil {
		return
	}
	if err = InspectStage(ctx, local, selected.Selection); err != nil {
		return
	}
	root, err := os.OpenRoot(local)
	if err != nil {
		return result, err
	}
	defer root.Close()
	err = withSSH(ctx, access, func(client *ssh.Client) error {
		return withSFTP(ctx, client, func(c *sftp.Client) error {
			// A parent with other-user write access could replace our
			// private child. Do not create files there.
			parent, e := c.Lstat(path.Dir(selected.Directory))
			if e != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 {
				return sshStageError("parent", "configuration", "select an existing protected remote parent directory", e)
			}
			if _, e = c.Lstat(selected.Directory); e == nil {
				if e = inspectSSHStage(ctx, client, c, selected); e != nil {
					return e
				}
				result.Verified, result.Reused = true, true
				return nil
			} else if !errors.Is(e, os.ErrNotExist) {
				return sshStageError("directory", "observation", "cannot establish remote destination state", e)
			}
			if e = c.Mkdir(selected.Directory); e != nil {
				return sshStageError("create", "outcome_unknown", "remote directory creation unconfirmed; inspect before retrying", e)
			}
			if e = c.Chmod(selected.Directory, 0700); e != nil {
				return sshStageError("protect", "outcome_unknown", "remote directory protection unconfirmed; no member transfer started", e)
			}
			dir, e := c.Lstat(selected.Directory)
			if e != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
				return sshStageError("protect", "integrity", "remote directory is not protected; no member transfer started", e)
			}
			_, syncSupported := c.HasExtension("fsync@openssh.com")
			for _, m := range selected.Selection.Members {
				if e = transferSSHMember(ctx, c, root, selected.Directory, m, syncSupported); e != nil {
					return e
				}
			}
			if e = inspectSSHStage(ctx, client, c, selected); e != nil {
				return e
			}
			result.Verified, result.FilesSynced = true, syncSupported
			return nil
		})
	})
	return
}

func transferSSHMember(ctx context.Context, c *sftp.Client, root *os.Root, dir string, m Member, syncSupported bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	source, err := root.OpenFile(filepath.FromSlash(m.Name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return diagnostic.Wrap("deployment.ssh.stage.local_source", err)
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil || !privateOwned(info, false) || info.Size() != m.Bytes {
		return sshStageError("local_source", "integrity", "selected local member no longer matches private stage", err)
	}
	f, err := c.OpenFile(path.Join(dir, m.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return sshStageError("create_member", "outcome_unknown", "remote member creation unconfirmed; inspect before retrying", err)
	}
	mode := os.FileMode(0600)
	if m.Executable {
		mode = 0700
	}
	err = f.Chmod(mode)
	if err == nil {
		var actual artifact.Identity
		actual, err = artifact.Copy(ctx, f, io.LimitReader(source, m.Bytes))
		if err == nil && actual != m.Identity {
			err = errors.New("selected local member bytes changed")
		}
		if err == nil {
			var extra [1]byte
			n, e := io.ReadFull(source, extra[:])
			if n != 0 || !errors.Is(e, io.EOF) {
				err = errors.New("selected local member has trailing or unreadable bytes")
			}
		}
	}
	if err == nil && syncSupported {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return sshStageError("transfer", "outcome_unknown", "remote transfer incomplete or unconfirmed; inspect exact stage, never overwrite partial bytes", err)
	}
	return nil
}

// RunStagedSSHLifecycle consumes only an exact executable and non-executable
// plan from the selected verified stage. Readback and the typed native
// action use the same authenticated SSH connection; no credential forwarding
// or new effect authority is introduced. The selected remote account remains
// responsible for protecting the stage against concurrent external changes.
func RunStagedSSHLifecycle(ctx context.Context, access SSHAccess, stage SSHStageSelection, executable, plan string, action SSHLifecycleAction, out io.Writer) error {
	if action == sshNodeIdentityFinalize {
		return sshFailure("action", "validation", "select the exact staged public identity response")
	}
	if err := stage.Validate(); err != nil {
		return err
	}
	var haveExe, havePlan bool
	for _, m := range stage.Selection.Members {
		if m.Name == executable && m.Executable {
			haveExe = true
		}
		if m.Name == plan && !m.Executable {
			havePlan = true
		}
	}
	if !haveExe || !havePlan {
		return sshFailure("stage_selection", "validation", "select the exact staged executable and protected plan members")
	}
	command, err := lifecycleCommand(SSHLifecycleSelection{Executable: path.Join(stage.Directory, executable), Plan: path.Join(stage.Directory, plan)}, action, out)
	if err != nil {
		return err
	}
	return withVerifiedSSHStage(ctx, access, stage, func(client *ssh.Client) error {
		return runSSHBootstrapSession(ctx, client, command, out)
	})
}

// FinalizeStagedSSHIdentity reuses the already verified bootstrap executable
// with an independently verified public-response stage. Neither stage is
// amended and no arbitrary command or remote file reader is exposed.
func FinalizeStagedSSHIdentity(ctx context.Context, access SSHAccess, stage SSHStageSelection, executable string, response SSHStageSelection, out io.Writer) error {
	if err := stage.Validate(); err != nil {
		return err
	}
	if err := response.Validate(); err != nil {
		return err
	}
	if stage.Directory == response.Directory || len(response.Selection.Members) != 2 {
		return sshFailure("identity_response", "validation", "select a separate exact public identity response stage")
	}
	var haveExe, havePlan, haveCertificate bool
	for _, m := range stage.Selection.Members {
		if m.Name == executable && m.Executable {
			haveExe = true
		}
	}
	for _, m := range response.Selection.Members {
		if !m.Executable && m.Bytes > 0 {
			havePlan = havePlan || m.Name == "identity-finalize.json"
			haveCertificate = haveCertificate || m.Name == "client.pem"
		}
	}
	if !haveExe || !havePlan || !haveCertificate {
		return sshFailure("identity_response", "validation", "select the verified bootstrap executable, public certificate and finalization plan")
	}
	command, err := lifecycleCommand(SSHLifecycleSelection{Executable: path.Join(stage.Directory, executable), Plan: path.Join(response.Directory, "identity-finalize.json")}, sshNodeIdentityFinalize, out)
	if err != nil {
		return err
	}
	return withSSH(ctx, access, func(client *ssh.Client) error {
		if err := withSFTP(ctx, client, func(c *sftp.Client) error {
			if err := inspectSSHStage(ctx, client, c, stage); err != nil {
				return err
			}
			return inspectSSHStage(ctx, client, c, response)
		}); err != nil {
			return err
		}
		return runSSHBootstrapSession(ctx, client, command, out)
	})
}

func withVerifiedSSHStage(ctx context.Context, access SSHAccess, stage SSHStageSelection, use func(*ssh.Client) error) error {
	return withSSH(ctx, access, func(client *ssh.Client) error {
		if err := withSFTP(ctx, client, func(c *sftp.Client) error { return inspectSSHStage(ctx, client, c, stage) }); err != nil {
			return err
		}
		return use(client)
	})
}

// SSHStagedWorkerSelection binds the independently selected bootstrap
// executable, remote owned store, operation and worker bytes. The worker
// may be a different verified artifact from the bootstrap executable.
type SSHStagedWorkerSelection struct {
	Stage        SSHStageSelection
	Executable   string
	Store        string
	Operation    string
	Worker       artifact.Identity
	PlanIdentity artifact.Identity
}

func (s SSHStagedWorkerSelection) selection() (string, WorkerSubmission, error) {
	if err := s.Stage.Validate(); err != nil {
		return "", WorkerSubmission{}, err
	}
	if !remotePath(s.Store) || !protocol.ValidID(s.Operation) || !validVersion(s.Worker) {
		return "", WorkerSubmission{}, sshFailure("worker_selection", "validation", "select exact store, operation and worker identity")
	}
	for _, m := range s.Stage.Selection.Members {
		if m.Name == s.Executable && m.Executable {
			unit := workerUnit(s.Store, s.Operation)
			return path.Join(s.Stage.Directory, m.Name), WorkerSubmission{
				Operation: s.Operation, Unit: unit,
				Plan:   path.Join(s.Store, "."+strings.TrimSuffix(unit, ".service"), workerPlanFile),
				Worker: s.Worker, PlanIdentity: s.PlanIdentity, State: "plan_retained",
			}, nil
		}
	}
	return "", WorkerSubmission{}, sshFailure("worker_selection", "validation", "select an exact staged executable member")
}

// ValidatePreparedWorker checks the deterministic native plan locator and
// exact retained identity before a caller presents or submits preparation.
func (s SSHStagedWorkerSelection) ValidatePreparedWorker(prepared WorkerSubmission) error {
	s.PlanIdentity = prepared.PlanIdentity
	_, expected, err := s.selection()
	if err != nil {
		return err
	}
	expected.State = "not_submitted"
	if !validVersion(expected.PlanIdentity) || prepared != expected {
		return sshFailure("worker_intent", "conflict", "prepared worker identity differs from selection")
	}
	return nil
}

// ObserveStagedSSHWorker uses the verified staged executable on the same
// authenticated connection. An absent/error response is not evidence that
// an earlier worker was never submitted.
func ObserveStagedSSHWorker(ctx context.Context, access SSHAccess, selected SSHStagedWorkerSelection, prepared bool, out io.Writer) error {
	executable, _, err := selected.selection()
	if err != nil {
		return err
	}
	command, err := workerObservationCommand(executable, selected.Store, selected.Operation, prepared, out)
	if err != nil {
		return err
	}
	return withVerifiedSSHStage(ctx, access, selected.Stage, func(client *ssh.Client) error {
		return runSSHBootstrapSession(ctx, client, command, out)
	})
}

// ScheduleStagedSSHWorker explicitly submits the selected retained plan,
// not a path chosen by remote stdout. Reobserve the exact protected
// intent after stage readback on the same pinned transport. The existing
// native worker admission and durable activation record still own effects.
func ScheduleStagedSSHWorker(ctx context.Context, access SSHAccess, selected SSHStagedWorkerSelection, out io.Writer) error {
	executable, expected, err := selected.selection()
	if err != nil {
		return err
	}
	if !validVersion(expected.PlanIdentity) {
		return sshFailure("worker_selection", "validation", "select exact retained worker plan bytes")
	}
	command, err := workerScheduleCommand(executable, expected.Plan, expected.Worker, out)
	if err != nil {
		return err
	}
	// Bind the exact retained bytes in the subsequent native command too,
	// so a changed plan between readback and exec cannot be submitted.
	command += " -plan-sha256 " + expected.PlanIdentity.SHA256
	var raw bytes.Buffer
	observe, err := workerObservationCommand(executable, selected.Store, selected.Operation, true, &raw)
	if err != nil {
		return err
	}
	return withVerifiedSSHStage(ctx, access, selected.Stage, func(client *ssh.Client) error {
		if err := runSSHBootstrapSession(ctx, client, observe, &raw); err != nil {
			return err
		}
		var retained WorkerSubmission
		d := json.NewDecoder(&raw)
		d.DisallowUnknownFields()
		var extra any
		if d.Decode(&retained) != nil || d.Decode(&extra) != io.EOF || retained != expected {
			return sshFailure("worker_intent", "conflict", "retained native worker identity differs from selection")
		}
		return runSSHBootstrapSession(ctx, client, command, out)
	})
}
