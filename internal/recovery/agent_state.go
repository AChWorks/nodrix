package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A node-local snapshot is distinct from a Controller recovery ZIP. It
// preserves SQLite and optional local handoff and engine selection state of one stopped Agent,
// not its deployment configuration, TLS trust, external effects or authority
// to run a clone.
const (
	AgentStateManifestMember = "agent-state.json"
	AgentJournalMember       = "journal.db"
	AgentTelemetryMember     = AgentJournalMember + ".telemetry"
	AgentHandoffMember       = AgentJournalMember + ".handoffs"
	AgentEngineProfileMember = AgentJournalMember + ".engine-profiles"
)

type AgentStateComponent struct {
	Component
	SchemaVersion int `json:"schema_version"`
}

type AgentStateManifest struct {
	Version                 int                   `json:"format_version"`
	Node                    string                `json:"node"`
	Epoch                   string                `json:"epoch"`
	StartedAt               time.Time             `json:"started_at"`
	FinishedAt              time.Time             `json:"finished_at"`
	TelemetryPresent        bool                  `json:"telemetry_present"`
	Components              []AgentStateComponent `json:"components"`
	LocalHandoffDirectories []string              `json:"local_handoff_directories,omitempty"`
	LocalEngineDirectories  []string              `json:"local_engine_directories,omitempty"`
}

func agentStateMembers(telemetry bool) []string {
	members := []string{AgentJournalMember}
	if telemetry {
		members = append(members, AgentTelemetryMember)
	}
	return members
}

func ValidateAgentStateManifest(m AgentStateManifest) error {
	if (m.Version != 1 && m.Version != 2 && m.Version != 3) || !protocol.ValidID(m.Node) || !protocol.ValidID(m.Epoch) ||
		m.StartedAt.IsZero() || m.FinishedAt.IsZero() {
		return invalid("agent_state.manifest", "invalid node-local snapshot format or identity")
	}
	names := agentStateMembers(m.TelemetryPresent)
	if len(m.Components) < len(names) {
		return invalid("agent_state.manifest", "incomplete node-local component inventory")
	}
	for i, c := range m.Components[:len(names)] {
		if c.Name != names[i] || c.Bytes == 0 || !protocol.ValidDigest(c.SHA256) || c.SchemaVersion <= 0 {
			return invalid("agent_state.manifest", "invalid node-local component identity")
		}
	}
	return validateAgentLocalStateManifest(m, len(names))
}

// CheckAgentStateDestination protects the selected source namespace even
// when an optional database, sidecar or lock does not currently exist.
// Compare actual parent-directory identity (including ordinary symlink
// or mount aliases). Preserve the source directory's filesystem lookup
// semantics; only the destination is normalized as in publication.
// The caller already owns a stable trusted source and destination parent;
// this is not a guard against concurrent hostile namespace mutation.
func CheckAgentStateDestination(destination, sourceDirectory string, sqliteMembers []string, otherMembers ...string) error {
	if destination == "" {
		return invalid("agent_state.destination", "explicit staging destination required")
	}
	destination, err := filepath.Abs(destination)
	if err != nil {
		return diagnostic.Wrap("recovery.agent_state.destination_path", err)
	}
	name := filepath.Base(destination)
	reserved := false
	for _, member := range otherMembers {
		reserved = reserved || name == member
	}
	for _, member := range sqliteMembers {
		for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".lock"} {
			reserved = reserved || name == member+suffix
		}
	}
	if !reserved {
		return nil
	}
	source, err := os.Stat(sourceDirectory)
	if err != nil {
		return diagnostic.Wrap("recovery.agent_state.source_parent", err)
	}
	parent, err := os.Stat(filepath.Dir(destination))
	if err != nil {
		return diagnostic.Wrap("recovery.agent_state.destination_parent", err)
	}
	if os.SameFile(source, parent) {
		return diagnostic.Known("recovery.agent_state.destination_conflict", "conflict", errors.New("destination occupies a reserved source state member; choose a separate destination"))
	}
	return nil
}

// NativeAgentCapture writes a standalone native database at an invocation-
// owned private path and returns its observed schema version. Source locks,
// SQLite snapshot acquisition and native validation belong to the Agent.
type NativeAgentCapture func(path, member string) (int, error)

func CreateAgentState(ctx context.Context, destination, node, epoch string, telemetry bool, handoffSource, engineSource string, capture NativeAgentCapture) (AgentStateManifest, error) {
	if !protocol.ValidID(node) || !protocol.ValidID(epoch) || capture == nil {
		return AgentStateManifest{}, invalid("agent_state.capture", "explicit node, epoch and native capture required")
	}
	m := AgentStateManifest{Version: 1, Node: node, Epoch: epoch, StartedAt: time.Now().UTC(), TelemetryPresent: telemetry}
	handoff, err := openLocalAgentSidecarSnapshot(ctx, handoffSource, destination, AgentHandoffMember)
	if err != nil {
		return AgentStateManifest{}, err
	}
	if handoff != nil {
		defer handoff.root.Close()
		m.Version = 2
		m.LocalHandoffDirectories = handoff.dirs
	}
	engines, err := openLocalAgentSidecarSnapshot(ctx, engineSource, destination, AgentEngineProfileMember)
	if err != nil {
		return AgentStateManifest{}, err
	}
	if engines != nil {
		defer engines.root.Close()
		m.Version = 3
		m.LocalEngineDirectories = engines.dirs
	}
	published, err := publishPrivateStage(ctx, destination, func(stage *os.Root, _ string) error {
		for _, name := range agentStateMembers(telemetry) {
			version, err := capture(filepath.Join(stage.Name(), name), name)
			if err != nil {
				return diagnostic.Wrap("recovery.agent_state.capture."+name, err)
			}
			if err = checkAgentStateSidecars(stage, name); err != nil {
				return err
			}
			f, err := openRegularStageMember(stage, name)
			if err != nil {
				return diagnostic.Wrap("recovery.agent_state.open_capture", err)
			}
			digest := sha256.New()
			n, copyErr := io.Copy(digest, &contextReader{ctx: ctx, reader: f})
			if err := errors.Join(copyErr, f.Sync(), f.Close()); err != nil {
				return diagnostic.Wrap("recovery.agent_state.sync_capture", err)
			}
			m.Components = append(m.Components, AgentStateComponent{
				Component:     Component{Name: name, Bytes: uint64(n), SHA256: hex.EncodeToString(digest.Sum(nil))},
				SchemaVersion: version,
			})
		}
		for _, sidecar := range []*localAgentSidecarSnapshot{handoff, engines} {
			if sidecar != nil {
				components, err := sidecar.capture(ctx, stage)
				if err != nil {
					return err
				}
				m.Components = append(m.Components, components...)
			}
		}
		m.FinishedAt = time.Now().UTC()
		if err := ValidateAgentStateManifest(m); err != nil {
			return err
		}
		return writeAgentStateManifest(stage, m)
	})
	if !published {
		return AgentStateManifest{}, err
	}
	return m, err
}

func writeAgentStateManifest(root *os.Root, m AgentStateManifest) error {
	return diagnostic.Wrap("recovery.agent_state.write_manifest", writeStageFile(root, AgentStateManifestMember, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(m)
	}))
}

func checkAgentStateSidecars(root *os.Root, name string) error {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := root.Lstat(name + suffix); err == nil {
			return invalid("agent_state.sidecar", "snapshot member is not a standalone SQLite file")
		} else if !errors.Is(err, os.ErrNotExist) {
			return diagnostic.Wrap("recovery.agent_state.sidecar", err)
		}
	}
	return nil
}

// ReadAgentStateManifest reads private metadata only. It is not component
// integrity evidence and does not establish source trust or current state.
func ReadAgentStateManifest(ctx context.Context, directory string) (AgentStateManifest, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return AgentStateManifest{}, diagnostic.Wrap("recovery.agent_state.open_directory", err)
	}
	defer root.Close()
	return readAgentStateManifest(ctx, root)
}

func readAgentStateManifest(ctx context.Context, root *os.Root) (AgentStateManifest, error) {
	var m AgentStateManifest
	f, err := openRegularStageMember(root, AgentStateManifestMember)
	if err != nil {
		return m, diagnostic.Wrap("recovery.agent_state.open_manifest", err)
	}
	defer f.Close()
	dec := json.NewDecoder(&contextReader{ctx: ctx, reader: f})
	dec.DisallowUnknownFields()
	if err = dec.Decode(&m); err != nil {
		return AgentStateManifest{}, diagnostic.Wrap("recovery.agent_state.decode_manifest", err)
	}
	var extra json.RawMessage
	if err = dec.Decode(&extra); err != io.EOF {
		if err != nil {
			return AgentStateManifest{}, diagnostic.Wrap("recovery.agent_state.decode_manifest", err)
		}
		return AgentStateManifest{}, invalid("agent_state.manifest", "trailing manifest content")
	}
	return m, ValidateAgentStateManifest(m)
}

// CheckAgentStateSnapshotLayout uses the same standalone-member and
// optional-spool rules as native restore staging. It does not verify
// member bytes or establish source trust; callers retain their exact
// manifest and member digest verification.
func CheckAgentStateSnapshotLayout(ctx context.Context, directory string, expected AgentStateManifest) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return diagnostic.Wrap("recovery.agent_state.open_directory", err)
	}
	defer root.Close()
	m, err := readAgentStateManifest(ctx, root)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(m, expected) {
		return diagnostic.Known("recovery.agent_state.source_changed", "conflict", errors.New("snapshot differs from accepted manifest"))
	}
	return checkAgentStateLayout(ctx, root, m)
}

func checkAgentStateLayout(ctx context.Context, root *os.Root, m AgentStateManifest) error {
	if !m.TelemetryPresent {
		if _, err := root.Lstat(AgentTelemetryMember); err == nil {
			return invalid("agent_state.manifest", "unexpected telemetry member in absent-spool snapshot")
		} else if !errors.Is(err, os.ErrNotExist) {
			return diagnostic.Wrap("recovery.agent_state.telemetry", err)
		}
	}
	for _, name := range agentStateMembers(true) {
		if err := checkAgentStateSidecars(root, name); err != nil {
			return err
		}
	}
	if err := checkAgentSidecarLayout(ctx, root, m, AgentHandoffMember, m.LocalHandoffDirectories); err != nil {
		return err
	}
	return checkAgentSidecarLayout(ctx, root, m, AgentEngineProfileMember, m.LocalEngineDirectories)
}

// NativeAgentVerification checks a private staged copy without mutating its
// bytes. The accepted manifest supplies the independently selected identity.
type NativeAgentVerification func(path string, component AgentStateComponent) error

// StageAgentState copies only the exact accepted component set, verifying the
// same opened source descriptors while copying. Native verification happens
// on the private copies before publication. Never use an archived path or
// overwrite a live/previous destination. The caller selects and trusts both
// parents and the expected manifest; no writer transfer is implied.
func StageAgentState(ctx context.Context, directory, destination string, expected AgentStateManifest, verify NativeAgentVerification) error {
	if err := ValidateAgentStateManifest(expected); err != nil {
		return err
	}
	if verify == nil {
		return invalid("agent_state.stage", "native verification required")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return diagnostic.Wrap("recovery.agent_state.open_directory", err)
	}
	defer root.Close()
	if err := CheckAgentStateDestination(destination, directory, agentStateMembers(true), AgentStateManifestMember, AgentHandoffMember, AgentEngineProfileMember); err != nil {
		return err
	}
	m, err := readAgentStateManifest(ctx, root)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(m, expected) {
		return diagnostic.Known("recovery.agent_state.source_changed", "conflict", errors.New("snapshot differs from accepted manifest"))
	}
	if err := checkAgentStateLayout(ctx, root, m); err != nil {
		return err
	}
	directories := append(append([]string(nil), m.LocalHandoffDirectories...), m.LocalEngineDirectories...)
	if err := checkAgentSidecarDestination(root, directories, destination); err != nil {
		return err
	}
	_, err = publishPrivateStage(ctx, destination, func(stage *os.Root, _ string) error {
		if err := makeAgentSidecarDirectories(stage, directories); err != nil {
			return err
		}
		for _, c := range m.Components {
			f, err := openRegularStageMember(root, c.Name)
			if err != nil {
				return diagnostic.Wrap("recovery.agent_state.open_member", err)
			}
			err = writeStageFile(stage, c.Name, func(w io.Writer) error {
				digest := sha256.New()
				n, err := io.Copy(io.MultiWriter(w, digest), &contextReader{ctx: ctx, reader: f})
				if err != nil {
					return err
				}
				if uint64(n) != c.Bytes || hex.EncodeToString(digest.Sum(nil)) != c.SHA256 {
					return invalid("agent_state.member_digest", "snapshot member does not match accepted size and digest")
				}
				return nil
			})
			if err = errors.Join(err, f.Close()); err != nil {
				return diagnostic.Wrap("recovery.agent_state.copy_member", err)
			}
			if c.SchemaVersion > 0 {
				if err = verify(filepath.Join(stage.Name(), c.Name), c); err != nil {
					return diagnostic.Wrap("recovery.agent_state.verify_member."+c.Name, err)
				}
			}
		}
		if err := syncAgentSidecarDirectories(stage, directories); err != nil {
			return err
		}
		return writeAgentStateManifest(stage, m)
	})
	return err
}
