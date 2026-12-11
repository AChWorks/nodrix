package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local sidecar snapshots preserve the exact directory/file inventory of
// the stopped Agent. Contents are opaque here; never follow archived
// external paths or infer native engine state from retained selections.
func validateAgentLocalStateManifest(m AgentStateManifest, sqliteCount int) error {
	files := m.Components[sqliteCount:]
	handoffEnd := 0
	for handoffEnd < len(files) && strings.HasPrefix(files[handoffEnd].Name, AgentHandoffMember+"/") {
		handoffEnd++
	}
	handoff, engines := files[:handoffEnd], files[handoffEnd:]
	if (m.Version == 1 && len(m.LocalHandoffDirectories) != 0) ||
		(m.Version == 2 && len(m.LocalHandoffDirectories) == 0) ||
		(m.Version < 3 && len(m.LocalEngineDirectories) != 0) ||
		(m.Version == 3 && len(m.LocalEngineDirectories) == 0) {
		return invalid("agent_state.local_state", "sidecar inventory differs from snapshot format")
	}
	if err := validateAgentSidecarManifest(AgentHandoffMember, m.LocalHandoffDirectories, handoff); err != nil {
		return err
	}
	return validateAgentSidecarManifest(AgentEngineProfileMember, m.LocalEngineDirectories, engines)
}

func validateAgentSidecarManifest(member string, dirs []string, files []AgentStateComponent) error {
	bad := func() error { return invalid("agent_state.local_state", "invalid private sidecar inventory") }
	if len(dirs) == 0 {
		if len(files) != 0 {
			return bad()
		}
		return nil
	}
	if dirs[0] != member {
		return bad()
	}
	seen := map[string]bool{member: true}
	for i, name := range dirs[1:] {
		if !fs.ValidPath(name) || !strings.HasPrefix(name, member+"/") ||
			name <= dirs[i] || !seen[path.Dir(name)] {
			return bad()
		}
		seen[name] = true
	}
	for i, c := range files {
		if !fs.ValidPath(c.Name) || !strings.HasPrefix(c.Name, member+"/") ||
			!seen[path.Dir(c.Name)] || seen[c.Name] || c.SchemaVersion != 0 ||
			!protocol.ValidDigest(c.SHA256) || (i > 0 && c.Name <= files[i-1].Name) {
			return bad()
		}
	}
	return nil
}

type localAgentSidecarSnapshot struct {
	root        *os.Root
	member      string
	dirs, files []string
}

func privateAgentSidecarEntry(info fs.FileInfo) bool {
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0077 == 0
}

// Inventory stable directories without following symlinks or special files.
// Only live state must satisfy the Agent's runtime private ownership;
// an explicitly selected restore archive may have a different owner.
func agentSidecarInventory(ctx context.Context, root *os.Root, start, member string, live bool) (dirs, files []string, err error) {
	info, err := root.Lstat(start)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, invalid("agent_state.local_state", "expected a real sidecar directory")
	}
	err = fs.WalkDir(root.FS(), start, func(name string, entry fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if live && !privateAgentSidecarEntry(info) {
			return invalid("agent_state.local_state", "source sidecar entry is not privately owned")
		}
		if start == "." {
			name = path.Join(member, name)
		}
		if info.IsDir() {
			dirs = append(dirs, name)
		} else if info.Mode().IsRegular() && name != member {
			files = append(files, name)
		} else {
			return invalid("agent_state.local_state", "expected regular private sidecar files and directories")
		}
		return nil
	})
	sort.Strings(dirs)
	sort.Strings(files)
	return dirs, files, diagnostic.Wrap("recovery.agent_state.local_state_inventory", err)
}

// The caller holds the existing native offline locks throughout capture.
func openLocalAgentSidecarSnapshot(ctx context.Context, source, destination, member string) (*localAgentSidecarSnapshot, error) {
	if source == "" {
		return nil, nil
	}
	info, err := os.Lstat(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, diagnostic.Wrap("recovery.agent_state.local_state_source", err)
	}
	if !info.IsDir() || !privateAgentSidecarEntry(info) {
		return nil, invalid("agent_state.local_state", "expected owned private sidecar directory")
	}
	root, err := os.OpenRoot(source)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.agent_state.local_state_source", err)
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, invalid("agent_state.local_state", "sidecar source identity changed")
	}
	dirs, files, err := agentSidecarInventory(ctx, root, ".", member, true)
	if err == nil {
		relative := make([]string, len(dirs))
		for i, name := range dirs {
			relative[i] = strings.TrimPrefix(strings.TrimPrefix(name, member), "/")
			if relative[i] == "" {
				relative[i] = "."
			}
		}
		err = checkAgentSidecarDestination(root, relative, destination)
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	return &localAgentSidecarSnapshot{root, member, dirs, files}, nil
}

func checkAgentSidecarDestination(root *os.Root, dirs []string, destination string) error {
	if len(dirs) == 0 {
		return nil
	}
	abs, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	parent, err := os.Stat(filepath.Dir(abs))
	if err != nil {
		return err
	}
	for _, name := range dirs {
		info, err := root.Stat(name)
		if err != nil {
			return err
		}
		if os.SameFile(info, parent) {
			return diagnostic.Known("recovery.agent_state.local_state_destination", "conflict", errors.New("destination is inside the selected sidecar state"))
		}
	}
	return nil
}

func makeAgentSidecarDirectories(root *os.Root, dirs []string) error {
	for _, dir := range dirs {
		if err := root.Mkdir(dir, 0700); err != nil {
			return diagnostic.Wrap("recovery.agent_state.local_state_directory", err)
		}
	}
	return nil
}

func syncAgentSidecarDirectories(root *os.Root, dirs []string) error {
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := syncStageDirectory(root, dirs[i]); err != nil {
			return diagnostic.Wrap("recovery.agent_state.local_state_sync", err)
		}
	}
	return nil
}

func (s *localAgentSidecarSnapshot) capture(ctx context.Context, stage *os.Root) ([]AgentStateComponent, error) {
	if err := makeAgentSidecarDirectories(stage, s.dirs); err != nil {
		return nil, err
	}
	var components []AgentStateComponent
	for _, name := range s.files {
		f, err := openRegularStageMember(s.root, strings.TrimPrefix(name, s.member+"/"))
		if err != nil {
			return nil, diagnostic.Wrap("recovery.agent_state.local_state_open", err)
		}
		st, err := f.Stat()
		if err != nil || !privateAgentSidecarEntry(st) {
			f.Close()
			return nil, invalid("agent_state.local_state", "source sidecar file is not privately owned")
		}
		digest := sha256.New()
		var n int64
		err = writeStageFile(stage, name, func(w io.Writer) error {
			var e error
			n, e = io.Copy(io.MultiWriter(w, digest), &contextReader{ctx: ctx, reader: f})
			return e
		})
		if err = errors.Join(err, f.Close()); err != nil {
			return nil, diagnostic.Wrap("recovery.agent_state.local_state_copy", err)
		}
		components = append(components, AgentStateComponent{Component: Component{Name: name, Bytes: uint64(n), SHA256: hex.EncodeToString(digest.Sum(nil))}})
	}
	return components, syncAgentSidecarDirectories(stage, s.dirs)
}

func checkAgentSidecarLayout(ctx context.Context, root *os.Root, m AgentStateManifest, member string, expectedDirs []string) error {
	if len(expectedDirs) == 0 {
		return nil
	}
	dirs, files, err := agentSidecarInventory(ctx, root, member, member, false)
	if err != nil {
		return err
	}
	var expected []string
	for _, c := range m.Components[len(agentStateMembers(m.TelemetryPresent)):] {
		if strings.HasPrefix(c.Name, member+"/") {
			expected = append(expected, c.Name)
		}
	}
	if !slices.Equal(dirs, expectedDirs) || !slices.Equal(files, expected) {
		return invalid("agent_state.local_state", "private sidecar layout differs from manifest")
	}
	return nil
}
